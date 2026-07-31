# Bitcoin 交易与区块 Hex 解析脚本使用说明


- `parse_tx.py`：解析一笔原始交易十六进制数据
- `parse_block.py`：解析一个完整区块十六进制数据

两个脚本都会输出三列表格：字节序号、原始十六进制数据、字段功能。

---

## 1. 环境要求

需要：

- Windows PowerShell
- Python 3

建议将下面三个文件放在同一目录：

```text
parse_tx.py
parse_block.py
README_使用说明.md
```

然后在该目录打开 PowerShell。

---

## 2. 使用 parse_tx.py

```powershell
py .\parse_tx.py "<完整交易Hex>"
```


## 3. 使用 parse_block.py

```powershell
py .\parse_block.py "<完整区块Hex>"
```


## 4. 脚本处理思路

### 交易解析

`parse_tx.py` 先把 Hex 转成字节数组，然后用游标从左向右读取：

1. Version
2. SegWit Marker 与 Flag
3. vin 数量
4. 所有输入
5. vout 数量
6. 所有输出
7. Witness
8. Locktime

固定长度字段按协议规定直接读取；脚本、输入输出数量和 Witness 等变长字段，则先读取数量或长度，再读取对应数据。

### 区块解析

`parse_block.py` 先读取固定 80 字节区块头：

1. Block Version
2. Previous Block Hash
3. Merkle Root
4. Timestamp
5. Bits
6. Nonce

然后读取区块交易数量，并复用交易解析逻辑，逐笔解析所有交易。

---

## 5. 输出字段说明

### 交易字段

| 字段 | 含义 |
|---|---|
| Version | 交易版本 |
| vin 数量 | 输入个数 |
| Previous TXID | 被花费旧输出所属的交易 |
| vout | 被花费旧交易的输出序号 |
| scriptSig | 传统交易的解锁脚本 |
| Sequence | 输入序列值 |
| vout 数量 | 新输出个数 |
| 金额 | 输出金额，单位为 sat |
| scriptPubKey | 新输出的锁定脚本 |
| Witness | SegWit 解锁或证明数据 |
| Locktime | 交易绝对时间锁 |

### 区块头字段

| 字段 | 含义 |
|---|---|
| Block Version | 区块版本 |
| Previous Block Hash | 前一区块哈希 |
| Merkle Root | 区块内交易集合摘要 |
| Timestamp | 区块时间戳 |
| Bits | PoW 目标值的紧凑编码 |
| Nonce | 矿工搜索有效区块哈希时调整的字段 |

---


