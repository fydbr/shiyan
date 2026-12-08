---
title: 两道长城杯往年题 —— 多项式素数 RSA 与 PNG 高度隐写
date: 2026-12-08 20:30:00
categories:
  - 题解
tags:
  - CTF
  - Crypto
  - Misc
  - RSA
  - 隐写
description: 一道 RSA 的素数来自多项式而不是随机数，一道 PNG 的高度字段被改小、flag 藏在像素最低位。两道都自己重建题目、自己写脚本解出来。
---

> **Flag：`flag{Ch4ngCh3ng_B3i_2021_b4by_rs4}` / `flag{CCB_2024_M1sc_pNg_LSB_cRc}`**
>
> 一句话：一道是「素数怎么造出来的」泄了底，一道是「PNG 的元数据被改过」没藏住。

---

## 0. 题目是哪来的

长城杯（网络安全 / 网数智安全大赛）的赛题原附件没有公开下载地址，公开的只有当年选手写的题解，里面留了加密函数结构和攻击思路，但不含 `n`、`c`、图片这些实际数据。

所以这两道是**照公开题解披露的算法结构重建的同构题**：参数自己搜、密文自己生成、脚本自己写、flag 自己跑出来。不是原题原附件，这点先说清楚。

参考的公开题解：

- 2021 Crypto `baby_rsa`：[CSDN](https://blog.csdn.net/weixin_56678592/article/details/120586024)
- 第一届 Crypto 复现：[CSDN](https://blog.csdn.net/qq_52193383/article/details/120392517)
- 2024 初赛 Misc：[CSDN](https://blog.csdn.net/weixin_52576029/article/details/143369861)
- 2024 PWN `kawayi`：[CSDN](https://blog.csdn.net/qq_63451318/article/details/139675385)

---

## 1. RSA：素数不是随机的时候

flag 切成两半，两个 RSA 实例分别加密，`e = 0x10001`。第一部分的素数是这样生成的：

```python
p = v1**(m1+1) - (v1+1)**m1     # 1025 位
q = v2**(m2+1) - (v2+1)**m2     # 1023 位
n = p * q                       # 2048 位
```

出题人的安全感来自「`v`、`m` 是秘密的」。

## 2. 第一部分：把 (v, m) 的搜索空间算出来

p 的数量级约等于 `(v+1)^m`，所以

```text
m ≈ log2(p) / log2(v+1) ≈ 1024 / log2(v+1)
```

**给定 v，m 几乎唯一确定**，根本不用二维盲扫。遍历 `v ∈ [2, 400]`，每个 v 只在估算的 m 附近 ±4 试算：

```python
def break_part1(n, max_v=400, window=4):
    for v in range(2, max_v + 1):
        lg = math.log2(v + 1)
        m0 = max(1, int(1024 / lg) - window)
        m1 = int(1024 / lg) + window
        for m in range(m0, m1 + 1):
            p = pow(v, m + 1) - pow(v + 1, m)
            if p <= 1 or n % p:
                continue
            q = n // p
            if p * q == n:
                return p, q, v, m
```

结果 `v1 = 257, m1 = 127`，`v2 = 367, m2 = 119`，`p*q == n` 成立，第一部分直接破。

> 原题自己写着断言 `q < p < q << 3`。看着像安全检查，其实是**给攻击者的礼物**——它排除了「p、q 差好几个数量级」的情况，搜索时算出比例离谱的候选可以立刻丢掉。

## 3. 第二部分：一个提示值把三元素分解降成三次方程

第二部分是 `n = f0 * f0 * f2 * h`，其中 `h = 2*(2*f0 + f2) - 1` 是白给的。

设重复因子为 `a`：

```text
h = 2*(2a + f2) - 1
=> 2a + f2 = (h+1)/2 = S
=> f2 = S - 2a
```

代回模数，两边除掉已知的 `h`：

```text
T = n / h = a² (S - 2a) = -2a³ + S·a²
=> g(a) = 2a³ - S·a² + T = 0
```

三元分解变成**一元三次方程求整数根**。别去套求根公式（判别式会炸），看单调性：

- `g'(a) = 2a(3a - S)`：`a < S/3` 递减，`a > S/3` 递增；
- `f2 > 0` 要求 `a < S/2`；
- 且 `g(S/2) = T > 0`、`g(S/3) = T - S³/27 < 0`。

唯一正根落在 `(S/3, S/2)`，**整数二分**几十步就出来：

```python
def break_part2(n, h):
    T = n // h
    S = (h + 1) // 2

    def g(a):
        return 2*a*a*a - S*a*a + T

    lo, hi = S // 3, S // 2 + 1
    while lo < hi:
        mid = (lo + hi) // 2
        if g(mid) < 0:
            lo = mid + 1
        else:
            hi = mid

    for a in (lo, lo - 1, lo + 1):
        f2 = S - 2*a
        if a > 0 and f2 > 0 and a*a*f2*h == n:
            return a, f2
```

多素数 RSA 的欧拉函数要**逐个素因子算**，这是最容易写错的地方：

```python
phi = a * (a - 1) * (f2 - 1) * (h - 1)   # a 出现了两次，指数是 2-1=1
```

写成 `(a-1)^2` 就会解出乱码。

## 4. 第一题结果

```text
v = 257, m = 127
p*q == n ? True
前半段明文 = b'flag{Ch4ngCh3ng_B3'
f0 = f1 = 8384524683515385108105863851946205079035...
n == f0*f0*f2*h ? True
后半段明文 = b'i_2021_b4by_rs4}'

flag = flag{Ch4ngCh3ng_B3i_2021_b4by_rs4}
```

---

## 5. PNG：高度字段被改了

第二道是 Misc。一张图打开只有顶上一条细缝，尺寸标着 `640 x 96`。

PNG 的 IHDR 结构：

```text
width(4) | height(4) | bitdepth(1) | colortype(1) | compression(1) | filter(1) | interlace(1)
```

出题人把 `height` 从 480 改成 96，**但后面那个 CRC32 还是按原高度算的**——只改了字段没重算校验。两把钥匙都能开：

**钥匙 A：CRC 反推。** 宽和其余字段已知，只有高度是未知量：

```python
for height in range(1, 20000):
    cand = width_bytes + struct.pack(">I", height) + tail
    if zlib.crc32(b"IHDR" + cand) & 0xFFFFFFFF == stored_crc:
        return height
```

**钥匙 B：IDAT 反算（更快，不依赖 CRC）。** 解压后每行固定 `1 + width*3` 字节（3 通道 8 位），除一下就是行数：

```python
raw = zlib.decompress(idat)
height = len(raw) // (1 + width * 3)
```

两条路都给出 **480**，互相印证。

## 6. LSB 提取

尺寸修好后，把像素 R→G→B 的最低位按顺序拼成比特流。坑在：flag 前面埋了 1000 位干扰噪声，只看开头全是点号，**必须扫全流找 `flag{`**：

```python
bits = [byte & 1 for row in rows for byte in row]

bytestream = bytearray()
for i in range(0, len(bits) - 7, 8):
    val = 0
    for b in bits[i:i+8]:
        val = (val << 1) | b
    bytestream.append(val)

hits = re.findall(rb"flag\{[^}]{0,80}\}", bytes(bytestream))
```

另外脚本里实现了完整的 PNG 反滤波（`None / Sub / Up / Average / Paeth` 五种 filter type），不然真实图片解出来是花的。

## 7. 第二题结果

```text
chunk 序列: ['IHDR', 'IDAT'×23, 'IEND']
IHDR 声明尺寸: 640 x 96
按 IDAT 解压长度反算的真实高度: 480
按 IHDR CRC 爆破出的高度: 480
两者一致: True
LSB 字节流前 300 字符:
    .............flag{CCB_2024_M1sc_pNg_LSB_cRc}............

flag = flag{CCB_2024_M1sc_pNg_LSB_cRc}
```

---

## 8. 踩坑记录

1. **位宽估算写错，候选数为 0。** 搜多项式素数时先用 `m * v.bit_length()` 估 p 的位数，错在 `v.bit_length()` 是 2 的幂次不是 `log2(v)`；改成 `m ≈ bits / log2(v+1)` 反推才搜到候选。
2. **`n ** (1/3)` 在 2048 位大数上直接 OverflowError。** Python 浮点装不下，任何 `float` 中转都要绕开，用纯整数二分。
3. **三重素数命中率太低，生成器跑不出来。** 每轮随机三个因子再判 `h` 素数，命中率 `(1/355)³`，20 万次都没出；改成**外层固定 f0、内层只刷 f2**，三重命中降成两重，立刻出。
4. **脚本路径写死。** 用相对路径读题目文件，换个工作目录就 FileNotFoundError；改成按 `__file__` 定位。

## 9. 复盘

- RSA 题的第一步不是「分解 n」，而是**看 n 是怎么造出来的**。素数生成只要有人为结构（多项式、重复因子、相邻素数），安全性就已经没了，本质是约束搜索题。
- 泄漏的提示越多，攻击越像做代数题。`h` 一个等式就把三元素分解降成三次方程——这种「多给一个等式」的设计在 CTF 里很常见。
- Misc 的基本功是**读格式规范**。IHDR 字段顺序、CRC 覆盖范围、IDAT 行宽算法，记住这三条，一半图片题都能开。隐写题永远扫全流，别只看开头。

## 10. 复现方式

脚本和题目都在本地 `changchengbei/` 目录，`--check` 会与答案文件比对：

```bash
python changchengbei/crypto/solve1.py --check
python changchengbei/misc/solve2.py --check
```

两道都是 `PASS`，退出码 0；并且 `gen → solve` 整条链在全新目录里也重跑过一遍，结果一致。
