"""验证全部数据并开奖（增强恢复逻辑）"""
import csv
import json
import hashlib
from common import (
    G, ORDER, INFINITY,
    point_to_hex, point_from_hex,
    hash_commitment, verify_encryption,
    interpolate_point
)

TICKET_INFO = "lottery_round_1"
T = 3   # 门限值，必须与 gen_tickets.py 中一致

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

    # 读取解密份额：decrypted[sender_uid][decryptor_uid] = Point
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

    # ===== 验证1：所有加密份额的零知识证明 =====
    print("开始验证加密份额证明...")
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

    # ===== 收集每个参与者的最终贡献 s_i * G =====
    contribs = {}
    for uid in range(1, N + 1):
        # 尝试从揭示中直接获取
        if uid in reveal:
            s, r = reveal[uid]
            expected_commit = hash_commitment(s, r, uid, TICKET_INFO).hex()
            if expected_commit == commits.get(uid) and (s * G) == poly_commits[uid][0]:
                print(f"参与者 {uid} 揭示有效，直接使用贡献点")
                contribs[uid] = s * G
                continue
            else:
                print(f"参与者 {uid} 揭示无效，尝试通过份额恢复...")

        # 未揭示或揭示无效，尝试份额恢复
        shares = decrypted.get(uid, {})   # {decryptor_uid: share}
        valid_shares = {}
        for dec_uid, share in shares.items():
            # 验证份额与多项式承诺一致
            sender_C = poly_commits[uid]
            expected = INFINITY
            for k, Ck in enumerate(sender_C):
                factor = pow(dec_uid, k, ORDER)
                expected = expected + factor * Ck
            if share == expected:
                valid_shares[dec_uid] = share
        if len(valid_shares) >= T:
            contrib = interpolate_point(valid_shares, set(valid_shares.keys()))
            contribs[uid] = contrib
            print(f"参与者 {uid} 贡献点通过 {len(valid_shares)} 个份额重构成功")
        else:
            print(f"错误：参与者 {uid} 无法恢复（揭示无效且有效份额 {len(valid_shares)} < {T}）")
            return

    # ===== 生成随机种子 =====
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

    # ===== 输出验证报告 =====
    print("\n===== 验证报告 =====")
    print("1. 所有加密份额零知识证明有效")
    print("2. 承诺验证失败或未揭示的参与者已通过 PVSS 恢复贡献")
    print("3. 最终随机种子由全体参与者真实秘密共同决定")
    print(f"4. 中奖结果：{winner_name}")

if __name__ == '__main__':
    main()