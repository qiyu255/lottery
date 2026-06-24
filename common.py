import hashlib
import secrets
import csv
import json
import os
from typing import List, Tuple, Dict, Set

from ecdsa import SECP256k1
from ecdsa.ellipticcurve import Point, INFINITY

# ------------------------------
# 全局参数
# ------------------------------
CURVE = SECP256k1.curve
G = SECP256k1.generator       # 生成元
ORDER = SECP256k1.order       # 曲线阶

# ------------------------------
# 工具函数
# ------------------------------
def random_scalar() -> int:
    """生成 [1, ORDER-1] 的随机标量"""
    return secrets.randbelow(ORDER - 1) + 1

def point_to_bytes(P: Point) -> bytes:
    """将椭圆曲线点序列化为字节（32字节 x + 32字节 y）"""
    return P.x().to_bytes(32, 'big') + P.y().to_bytes(32, 'big')

def point_from_coords(x: int, y: int) -> Point:
    """根据坐标还原椭圆曲线点（仿射坐标）"""
    return Point(CURVE, x, y)

def point_to_hex(P: Point) -> str:
    """将点转换为 hex 字符串，格式 "x_hex,y_hex" """
    if P is None or P == INFINITY:
        return "0,0"
    return f"{P.x():x},{P.y():x}"

def point_from_hex(s: str) -> Point:
    """从 "x_hex,y_hex" 还原点"""
    if s == "0,0":
        return INFINITY
    x_hex, y_hex = s.split(',')
    return point_from_coords(int(x_hex, 16), int(y_hex, 16))

def hash_points(*points: Point) -> int:
    """对多个点进行哈希，输出一个标量"""
    h = hashlib.sha256()
    for p in points:
        h.update(point_to_bytes(p))
    return int.from_bytes(h.digest(), 'big') % ORDER

def hash_commitment(s: int, r: int, uid: int, info: str) -> bytes:
    """生成承诺哈希值"""
    h = hashlib.sha256()
    h.update(s.to_bytes(32, 'big'))
    h.update(r.to_bytes(32, 'big'))
    h.update(uid.to_bytes(4, 'big'))
    h.update(info.encode())
    return h.digest()

# ------------------------------
# 加解密与零知识证明
# ------------------------------
def encrypt_share(P: Point, receiver_pk: Point) -> Tuple[Point, Point, Tuple[int, int]]:
    """
    用接收方公钥加密一个份额点 P
    返回: (A, B, (c, z))
        A = r * G
        B = P + r * receiver_pk
    """
    r = random_scalar()
    A = r * G
    B = P + r * receiver_pk

    # Chaum-Pedersen 证明
    w = random_scalar()
    a1 = w * G
    a2 = w * receiver_pk
    c = hash_points(A, B, P, receiver_pk, a1, a2)
    z = (w + c * r) % ORDER
    return (A, B, (c, z))

def verify_encryption(A: Point, B: Point, P: Point, receiver_pk: Point,
                      proof: Tuple[int, int]) -> bool:
    """验证加密份额的零知识证明（避免点减法）"""
    c, z = proof
    # a1' = zG - cA  →  zG + (ORDER - c)A
    a1p = z * G + ((ORDER - c) % ORDER) * A
    # a2' = zrk - cB + cP  →  zrk + (ORDER - c)B + cP
    a2p = z * receiver_pk + ((ORDER - c) % ORDER) * B + c * P
    c_prime = hash_points(A, B, P, receiver_pk, a1p, a2p)
    return c == c_prime

def decrypt_share(A: Point, B: Point, sk: int) -> Point:
    """用私钥解密得到份额点：B - skA → B + (ORDER - sk)*A"""
    return B + ((ORDER - sk) % ORDER) * A

# ------------------------------
# 拉格朗日插值
# ------------------------------
def lagrange_coeffs(indices: Set[int]) -> Dict[int, int]:
    """计算拉格朗日系数 λ_j = Π_{m≠j} (0 - m)/(j - m) mod ORDER"""
    coeffs = {}
    for j in indices:
        num = 1
        den = 1
        for m in indices:
            if m != j:
                num = (num * (-m)) % ORDER
                den = (den * (j - m)) % ORDER
        coeffs[j] = (num * pow(den, -1, ORDER)) % ORDER
    return coeffs

def interpolate_point(shares: Dict[int, Point], indices: Set[int]) -> Point:
    """通过拉格朗日插值恢复 f(0) * G"""
    coeffs = lagrange_coeffs(indices)
    result = INFINITY
    for j, share in shares.items():
        lam = coeffs[j]
        result = result + lam * share
    return result

def ensure_cache_dir():
    """确保 cache 目录存在"""
    os.makedirs("cache", exist_ok=True)