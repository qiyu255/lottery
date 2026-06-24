# PVSS Lottery Demo

## Run
```sh
python gen_users.py
python gen_keys.py
python gen_tickets.py
python reveal_and_decrypt.py
python verify_and_draw.py
```

## Cache file

### 2. `cache/keys.csv`
**生成脚本**：`gen_keys.py`  
**字段**：`uid`, `sk_hex`, `pk_hex`  
**说明**：每个参与者的椭圆曲线密钥对（私钥 `sk`、公钥 `Pk = sk * G`），以十六进制存储。  
**关联**：通过 `uid` 与 `users.csv` 一对一关联。  
**下游使用**：
- `gen_tickets.py` 读取 `pk_hex` 用于加密份额。
- `reveal_and_decrypt.py` 读取 `sk_hex` 解密份额。
- `verify_and_draw.py` 读取 `pk_hex` 验证零知识证明。

---

### 3. `cache/ticket_secrets.csv`
**生成脚本**：`gen_tickets.py`  
**字段**：`uid`, `s_hex`, `r_hex`  
**说明**：每个参与者购票时生成的随机秘密 `s` 和承诺随机数 `r`。**这是原型中为了模拟揭示阶段而额外保存的原始值，实际系统中应由参与者自己保密，揭示时自行广播。**  
**关联**：通过 `uid` 与 `users.csv` 一对一关联。  
**下游使用**：
- `reveal_and_decrypt.py` 读取这些值进行揭示（模拟诚实揭示），也可故意不揭示某些 `uid`（如 `uid=4`）来模拟作恶。

---

### 4. `cache/ticket_commits.csv`
**生成脚本**：`gen_tickets.py`  
**字段**：`uid`, `commitment_hex`  
**生成公式**：`commitment = SHA256( s ‖ r ‖ uid ‖ ticket_info )`  
**说明**：参与者对秘密 `s` 的哈希承诺，用于后续验证揭示值是否被篡改。  
**关联**：通过 `uid` 与 `users.csv` 一对一关联。  
**下游使用**：
- `verify_and_draw.py` 验证揭示的 `(s, r)` 重新计算哈希是否与本字段匹配。

---

### 5. `cache/poly_commits.csv`
**生成脚本**：`gen_tickets.py`  
**字段**：`uid`, `poly_commits_json`  
**内容**：JSON 数组，例如 `["x1,y1","x2,y2",...]`，表示多项式系数对应的椭圆曲线点 `C_k = a_k * G`，其中 `a_0 = s`。  
**说明**：这是 PVSS 的公开多项式承诺，用于验证所有加密份额和解密份额的正确性。  
**关联**：通过 `uid` 与 `users.csv` 一对一关联。  
**下游使用**：
- `reveal_and_decrypt.py`：计算期望份额 `Σ (to_uid^k) * C_k`，验证解密份额。
- `verify_and_draw.py`：验证零知识证明时计算预期份额点；验证解密份额；重构缺失的 `s*G` 时也需校验份额与承诺一致。

---

### 6. `cache/encrypted_shares.csv`
**生成脚本**：`gen_tickets.py`  
**字段**：`from_uid`, `to_uid`, `A_hex`, `B_hex`, `c`, `z`  
**含义**：
- `from_uid`：发送者（秘密拥有者）
- `to_uid`：接收者（份额解密者）
- `(A, B)`：用接收者公钥 `pk_{to_uid}` 加密的份额点密文
- `(c, z)`：非交互式零知识证明，证明密文确实加密了正确的多项式份额点

**关联**：
- `from_uid` → `poly_commits.uid`：提供了多项式承诺
- `to_uid` → `keys.uid`：确定加密所用公钥
- 份额预期值等于 `Σ (to_uid^k) * C_k`，其中 `C_k` 来自 `from_uid` 的多项式承诺

**下游使用**：
- `reveal_and_decrypt.py`：`to_uid` 对应的参与者用自己的私钥解密得到份额，并用 `from_uid` 的多项式承诺验证。
- `verify_and_draw.py`：验证每个加密份额的零知识证明 `(c,z)` 是否有效；若某 `from_uid` 未揭示秘密，则从解密份额中恢复其贡献。

---

### 7. `cache/reveal_secrets.csv`
**生成脚本**：`reveal_and_decrypt.py`  
**字段**：`uid`, `s_hex`, `r_hex`  
**说明**：参与者最终广播的秘密值（作恶者可能不出现）。与 `ticket_secrets.csv` 结构相同，但可能缺少某些 `uid` 或值被篡改（当前原型仅模拟缺失）。  
**关联**：通过 `uid` 与 `ticket_commits.csv` 及 `poly_commits.csv` 关联。  
**下游使用**：
- `verify_and_draw.py`：检查 `SHA256(s‖r‖uid‖ticket_info) == commitment`，并检查 `s*G == poly_commits[uid][0]`。

---

### 8. `cache/decrypted_shares.csv`
**生成脚本**：`reveal_and_decrypt.py`  
**字段**：`decryptor_uid`, `sender_uid`, `share_hex`  
**含义**：
- `decryptor_uid`：解密者（即 `encrypted_shares` 中的 `to_uid`）
- `sender_uid`：秘密的原始拥有者（即 `from_uid`）
- `share_hex`：解密得到的明文份额点 `f_{sender}(decryptor_uid) * G`

**关联**：
- `sender_uid` → `poly_commits.uid`：可验证 `share_hex` 是否等于 `Σ (decryptor_uid^k) * C_k`
- 通过 `sender_uid` 和 `decryptor_uid` 组合索引

**下游使用**：
- `verify_and_draw.py`：当某个 `sender_uid` 未揭示秘密时，从本文件收集至少 `t` 个不同的 `decryptor_uid` 提供的有效份额，进行拉格朗日插值恢复 `s_{sender} * G`。

---

### 数据关联总览图

```
users.csv (uid)
  ↓ 1:1
keys.csv (uid, sk, pk)
  ↓ pk 用于加密                     ↓ sk 用于解密
encrypted_shares.csv (from_uid, to_uid, ...) 
  ↓ from_uid                  ↓ to_uid
poly_commits.csv (uid, C_k)   reveal_and_decrypt → decrypted_shares.csv (decryptor_uid, sender_uid, share)
  ↓ uid 一致
ticket_commits.csv (uid, commitment)
  ↓ 验证揭示
ticket_secrets.csv (uid, s, r) → reveal_secrets.csv (uid, s, r)
```

**关系键**：
- 所有文件以 `uid` 作为参与者主键。
- `encrypted_shares` 和 `decrypted_shares` 用 `(from_uid, to_uid)` 表示参与者间的交互。
- 多项式承诺 `poly_commits` 是验证加密/解密份额正确性的核心锚点。

任何第三方只要拥有 `cache/` 下的所有文件，就可以独立运行 `verify_and_draw.py`，重新执行所有验证步骤，计算出最终种子和中奖者，**无需信任任何一方**。