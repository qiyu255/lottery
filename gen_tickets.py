"""购票阶段：生成随机秘密、多项式承诺、加密份额，写入多个 CSV 文件"""
import csv
import json
from common import (
    ensure_cache_dir, random_scalar, G, ORDER,
    point_to_hex, point_from_hex, hash_commitment, encrypt_share
)

TICKET_INFO = "lottery_round_1"
T = 3  # PVSS 门限

def main():
    ensure_cache_dir()
    # 读取用户和公钥
    with open('cache/users.csv', 'r', encoding='utf-8') as f:
        users = list(csv.DictReader(f))
    all_pks = {}
    with open('cache/keys.csv', 'r', encoding='utf-8') as f:
        for row in csv.DictReader(f):
            uid = int(row['uid'])
            all_pks[uid] = point_from_hex(row['pk_hex'])

    N = len(users)
    # 输出文件句柄
    comm_file = open('cache/ticket_commits.csv', 'w', newline='', encoding='utf-8')
    comm_writer = csv.DictWriter(comm_file, ['uid', 'commitment_hex'])
    comm_writer.writeheader()

    sec_file = open('cache/ticket_secrets.csv', 'w', newline='', encoding='utf-8')
    sec_writer = csv.DictWriter(sec_file, ['uid', 's_hex', 'r_hex'])
    sec_writer.writeheader()

    poly_file = open('cache/poly_commits.csv', 'w', newline='', encoding='utf-8')
    poly_writer = csv.DictWriter(poly_file, ['uid', 'poly_commits_json'])
    poly_writer.writeheader()

    enc_file = open('cache/encrypted_shares.csv', 'w', newline='', encoding='utf-8')
    enc_writer = csv.DictWriter(enc_file, ['from_uid', 'to_uid', 'A_hex', 'B_hex', 'c', 'z'])
    enc_writer.writeheader()

    for u in users:
        uid = int(u['uid'])
        s = random_scalar()
        r = random_scalar()
        commitment = hash_commitment(s, r, uid, TICKET_INFO).hex()
        comm_writer.writerow({'uid': uid, 'commitment_hex': commitment})
        sec_writer.writerow({'uid': uid, 's_hex': hex(s), 'r_hex': hex(r)})

        # 多项式系数
        coeffs = [s]
        for _ in range(T - 1):
            coeffs.append(random_scalar())
        C_points = [coeff * G for coeff in coeffs]
        poly_writer.writerow({
            'uid': uid,
            'poly_commits_json': json.dumps([point_to_hex(p) for p in C_points])
        })

        # 加密份额给其他人
        for j in range(1, N + 1):
            if j == uid:
                continue
            P = None
            for k, Ck in enumerate(C_points):
                factor = pow(j, k, ORDER)
                term = factor * Ck
                if P is None:
                    P = term
                else:
                    P = P + term
            A, B, proof = encrypt_share(P, all_pks[j])
            c, z = proof
            enc_writer.writerow({
                'from_uid': uid,
                'to_uid': j,
                'A_hex': point_to_hex(A),
                'B_hex': point_to_hex(B),
                'c': c,
                'z': z
            })

    comm_file.close()
    sec_file.close()
    poly_file.close()
    enc_file.close()
    print("购票阶段完成，已生成所有中间数据。")

if __name__ == '__main__':
    main()