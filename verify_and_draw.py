"""验证全部数据并开奖"""
import csv
import json
from common import (
    G, ORDER, INFINITY,
    point_to_hex, point_from_hex,
    hash_commitment, verify_encryption,
    interpolate_point
)

TICKET_INFO = "lottery_round_1"

def main():
    # 读取所有缓存
    with open('cache/users.csv', 'r', encoding='utf-8') as f:
        users = {int(r['uid']): r['name'] for r in csv.DictReader(f)}
    N = len(users)

    keys = {}
    with open('cache/keys.csv', 'r', encoding='utf-8') as f:
        for row in csv.DictReader(f):
            uid = int(row['uid'])
            keys[uid] = {
                'sk': int(row['sk_hex'], 16),
                'pk': point_from_hex(row['pk_hex'])
            }

    commits = {}
    with open('cache/ticket_commits.csv', 'r', encoding='utf-8') as f:
        for row in csv.DictReader(f):
            commits[int(row['uid'])] = row['commitment_hex']

    poly_commits = {}
    with open('cache/poly_commits.csv', 'r', encoding='utf-8') as f:
        for row in csv.DictReader(f):
            uid = int(row['uid'])
            poly_commits[uid] = [point_from_hex(ph) for ph in json.loads(row['poly_commits_json'])]

    enc_shares = {}
    with open('cache/encrypted_shares.csv', 'r', encoding='utf-8') as f:
        for row in csv.DictReader(f):
            f_uid = int(row['from_uid'])
            t_uid = int(row['to_uid'])
            A = point_from_hex(row['A_hex'])
            B = point_from_hex(row['B_hex'])
            proof = (int(row['c']), int(row['z']))
            if f_uid not in enc_shares:
                enc_shares[f_uid] = {}
            enc_shares[f_uid][t_uid] = (A, B, proof)

    reveal = {}
    try:
        with open('cache/reveal_secrets.csv', 'r', encoding='utf-8') as f:
            for row in csv.DictReader(f):
                uid = int(row['uid'])
                reveal[uid] = (int(row['s_hex'], 16), int(row['r_hex'], 16))
    except FileNotFoundError:
        pass  # 没有揭示则 reveal 为空

    decrypted = {}
    try:
        with open('cache/decrypted_shares.csv', 'r', encoding='utf-8') as f:
            for row in csv.DictReader(f):
                dec_uid = int(row['decryptor_uid'])
                snd_uid = int(row['sender_uid'])
                share = point_from_hex(row['share_hex'])
                if snd_uid not in decrypted:
                    decrypted[snd_uid] = {}
                decrypted[snd_uid][dec_uid] = share  # 发送者 uid -> 解密者 uid -> share
    except FileNotFoundError:
        pass

    # ===== 验证1：承诺正确性 =====
    print("开始验证...")
    for uid in range(1, N+1):
        if uid in reveal:
            s, r = reveal[uid]
            expected_commit = hash_commitment(s, r, uid, TICKET_INFO).hex()
            if expected_commit != commits.get(uid):
                print(f"错误：参与者 {uid} 承诺验证失败！")
                return
            # 检查 s*G 与 poly_commits[uid][0] 是否相等
            if s * G != poly_commits[uid][0]:
                print(f"错误：参与者 {uid} 揭示的秘密与多项式承诺不符！")
                return
            print(f"参与者 {uid} 揭示验证通过")
        else:
            print(f"参与者 {uid} 未揭示（将尝试通过份额恢复）")

    # ===== 验证2：所有加密份额的零知识证明 =====
    for f_uid, recipients in enc_shares.items():
        for t_uid, (A, B, proof) in recipients.items():
            receiver_pk = keys[t_uid]['pk']
            # 计算预期份额点 P = Σ (t_uid^k) * C_k
            sender_C = poly_commits[f_uid]
            expected_P = INFINITY
            for k, Ck in enumerate(sender_C):
                factor = pow(t_uid, k, ORDER)
                expected_P = expected_P + factor * Ck
            if not verify_encryption(A, B, expected_P, receiver_pk, proof):
                print(f"错误：从 {f_uid} 到 {t_uid} 的加密份额证明无效！")
                return
    print("所有加密份额的零知识证明验证通过")

    # ===== 恢复每个参与者的贡献点 s_i * G =====
    contribs = {}  # uid -> Point
    for uid in range(1, N+1):
        if uid in reveal:
            s, r = reveal[uid]
            contribs[uid] = s * G
        else:
            # 通过解密份额重构
            if uid in decrypted:
                shares = decrypted[uid]  # {解密者uid: share}
            else:
                shares = {}
            # 过滤有效份额（与多项式承诺一致）
            valid_shares = {}
            for dec_uid, share in shares.items():
                # 验证 share == Σ (dec_uid^k) * C_k
                sender_C = poly_commits[uid]
                expected = INFINITY
                for k, Ck in enumerate(sender_C):
                    factor = pow(dec_uid, k, ORDER)
                    expected = expected + factor * Ck
                if share == expected:
                    valid_shares[dec_uid] = share
            if len(valid_shares) < 3:  # 门限 t=3
                print(f"错误：参与者 {uid} 未揭示且有效份额不足 {len(valid_shares)}，无法恢复！")
                return
            contrib = interpolate_point(valid_shares, set(valid_shares.keys()))
            contribs[uid] = contrib
            print(f"参与者 {uid} 贡献点通过 {len(valid_shares)} 个份额重构成功")

    # ===== 生成随机种子 =====
    import hashlib
    h = hashlib.sha256()
    for uid in sorted(contribs.keys()):
        pt = contribs[uid]
        h.update(pt.x().to_bytes(32, 'big'))
        h.update(pt.y().to_bytes(32, 'big'))
    seed = h.digest()
    seed_int = int.from_bytes(seed, 'big')
    print(f"种子哈希: {seed.hex()}")

    # ===== 确定中奖者 =====
    winner_index = (seed_int % N) + 1
    winner_name = users[winner_index]
    print(f"中奖者: {winner_name} (uid: {winner_index})")

    # ===== 输出最终可验证报告 =====
    print("\n===== 验证报告 =====")
    print("1. 所有承诺与揭示匹配")
    print("2. 所有加密份额零知识证明有效")
    print("3. 解密份额与多项式承诺一致")
    print("4. 缺失秘密已通过 PVSS 成功重构")
    print("5. 最终种子可被任何第三方独立重算")
    print(f"6. 中奖结果：{winner_name}")

if __name__ == '__main__':
    main()