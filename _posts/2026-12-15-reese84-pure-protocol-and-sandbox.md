---
layout: post
title: "有手就行系列：Imperva Reese84 2026 版：动态拦截、双形态 PoW、bin1 载荷与补环境纯协议全链路"
date: 2026-12-15
categories: [逆向, Imperva]
tags: [有手就行系列, 逆向, Imperva, Incapsula, Distil Networks, Reese84, Bot Protection, PoW, BBS, SHA1, bin1, xorshift, 纯算, 补环境, JSDOM, TLS指纹, HTTP2指纹]
description: "2026 年 Imperva Reese84 的完整协议链路：以 Pokémon 动态拦截页为主目标、Pokémon Center 为静态对照，从随机脚本路径、visid_incap/incap_ses Cookie 链、gpc 挑战，到 BBS 大整数与 SHA-1 两种 PoW、隐藏 iframe 指纹采集、bin1 序列化、CRC32/PRNG/XOR/字节旋转变换，以及 p/st/sr/cr/og 的真实语义、Token 签发、快速续期和业务回源。重点纠正旧版资料里 st 必为当前时间、cr 必为载荷校验和、version 必为 beta 的过期结论，并区分 Token 签发成功、PoW 数学验证通过和业务直接放行这三种不同层次的成功。"
faq:
  - q: "Reese84 只用 Python requests 直接请求页面能过吗？"
    a: "不能把它当成一个固定 Cookie 或一道简单签名题。至少需要保持同一出口和同一会话，完成页面 Cookie 初始化、动态传感器下载、gpc 挑战、环境指纹采集、bin1 序列化与编码、interrogation 提交、Token 挂载和后续续期；TLS/HTTP2 指纹还要与载荷声称的浏览器一致。"
  - q: "Reese84 的 PoW 是不是不断做 SHA-1，直到前导零足够多？"
    a: "不完全是。普通分支确实是 SHA-1，但它是 16 字节 seed、4 字节大端 nonce 和 4 字节零值拼成 24 字节消息，要求摘要的 20 字节与目标全部相等。动态拦截还可以使用 BBS 大整数分支：不断迭代 state=state² mod m，找到下一次平方恰好等于 a 的前驱 w。"
  - q: "st、sr、cr 分别是当前时间、随机数和 p 的 CRC32 吗？"
    a: "在当前 stable 样本中不是。st/sr 是同一份传感器脚本绑定的参数，重复执行时保持不变；cr 是 (Math.random()*2^30)|0 得到的 30 位非负整数，是编码输入种子，不是最终 p 的校验和。编码初始化还会计算 CRC32(ASCII(cr||sr))，不能把这两个 CRC 用途混为一谈。"
  - q: "拿到 token 和 renewInSec 是否代表业务页面已经放行？"
    a: "不是。token 与 renewInSec 证明传感器载荷被接受；业务边缘还会结合出口 IP、TLS、Cookie 链、行为状态和站点策略决定是否直接返回内容。实测 Token 成功签发后，回源仍可能返回带 CWUDNSAI 的 403，继续进入 hCaptcha 或其他人机验证。"
  - q: "stable 版本每次续期都要重新上传完整指纹吗？"
    a: "不一定。旧 Token 仍有效时，stable 传感器会先把旧 Token 作为 JSON 字符串单独 POST 到原端点，服务端直接返回续期 Token 和新的 renewInSec。只有旧 Token 过期、需要重采或策略要求时，才走 old_token 加新 interrogation 的完整路径。"
  - q: "目前是否已经把完整 p 全部改成 Python 纯算？"
    a: "还不能这么说。st/sr/cr/og、两种 PoW、CRC 初始化、PRNG 步进和末段字节变换已经纯 Python 化并有黄金测试；完整 bin1 全字段 writer 与所有动态位置置换目前仍执行原始传感器。当前是补环境主链已真实签发、纯算子链已验证的混合实现，不冒充 100% Python 重写完整 p。"
---

## 0、背景介绍

前面几篇拆了 Cloudflare、Akamai 和 DataDome。Cloudflare 的难点在 VM 程序与会话级加密信封；Akamai 的重点是 sensor 内容校验与 `_abck` 状态；DataDome 则用一组对照实验证明：拿到 Cookie 不一定就等于通过。

这次轮到 **Imperva Advanced Bot Protection 里的 Reese84**。

Reese84 的传感器技术可以追溯到 Imperva 收购的 Distil Networks。它与传统的 `visid_incap_*`、`incap_ses_*`、`nlbi_*` Cookie 共同工作，也可能和旧版 `___utmvc` 或其他站点策略叠加。它最常见的两种表面形态是：

1. **静态后台模式**：页面看起来正常，HTML 里挂一个异步脚本，传感器在后台采集指纹并签发 `reese84`；
2. **动态拦截模式**：页面显示 “Pardon Our Interruption”，客户端先完成 PoW，再提交 interrogation，通过后才回到业务页面。

这次没有把 Air Greenland 直接当成唯一样本。实测它当前的公开页面没有直接暴露完整 Reese84 链，而 Pokémon 的两个站点恰好能在同一厂商体系里覆盖两种模式：

| 目标 | 模式 | 当前实测特征 |
| --- | --- | --- |
| `join.pokemon.com` | 动态拦截 | “Pardon Our Interruption”、带随机 ID 的脚本路径、BBS 大整数 PoW |
| `www.pokemoncenter.com` | 静态后台 | 约 829 KB 传感器、Imperva Cookie 链、直接 interrogation |
| `www.copaair.com` | 额外对照 | Reese84 与 DataDome 叠加，不适合单独归因 Reese84 的业务结果 |

最终实现仍然是两条路：

- **补环境主链**：Python 负责真实网络，Node VM + JSDOM 执行原始传感器，不启动 Chromium；
- **纯算子链**：Python 独立计算两种 PoW、`st/sr/cr/og`、CRC 初始化、PRNG 步进与末段字节变换，再用真实端点验证签发。

这篇会把链路和参数构造尽量讲细，也会明确哪些已经逐字节证明、哪些仍然由原始传感器计算。**不把“跑出一个 Token”包装成“所有风控都结束了”，也不把“PoW 已纯算”扩大成“完整 p 已 100% 脱离 JS”。**

> 仅用于自有站点或明确授权的测试环境。本文只做低频、只读的协议验证，不提供可直接复用的会话 Token，也不以高并发扫描目标站点。文中的浏览器平台、版本、屏幕尺寸、GPU/WebGL 等参考设备信息均做脱敏，不公开真实本机指纹。

---

## 1、先定义成功：这里其实有三层判据

Reese84 最容易误判的地方，是把不同层次的“成功”混成一件事。

### 1.1 第一层：本地数学验证通过

客户端可以离线回答：

- PoW 的 SHA-1 摘要是否精确匹配目标？
- BBS 的答案是否满足 `w² mod m == a`？
- `st/sr/cr` 是否在正确范围内？
- PRNG 是否复现了 JS 的有符号 32 位语义？
- 请求 envelope 的字段、版本、耗时和时间窗口是否合法？

这层不需要消耗网络请求，适合写黄金测试和版本回归。但它只能证明“数学上算对了”，不能证明 Imperva 接受整个环境。

### 1.2 第二层：Imperva 签发 Token

向传感器端点提交 interrogation 后，服务端返回：

```json
{
  "token": "3:KUwWTHDjs5wOatzv7+QyjA==:...",
  "renewInSec": 876,
  "cookieDomain": ".pokemon.com"
}
```

这说明服务端至少接受了本次传感器载荷及其关联状态。最终一次动态模式实测：

```text
mode              dynamic
version           stable
gpcSeen           true
p length          28600
renewInSec        876
purePoW verified  true
```

**“签发 Token”是 Reese84 协议层最重要的成功信号。**

### 1.3 第三层：业务回源直接放行

最后还要把 `reese84` 与 Imperva 会话 Cookie 一起带回业务页：

```text
GET 业务页 + reese84 + visid_incap + incap_ses + nlbi
  ├── 200 + 真实业务内容
  ├── 200 + 动态拦截 HTML
  └── 403 + CWUDNSAI / incident ID / hCaptcha
```

当前测试出口在 Token 签发后仍会遇到 `403 + CWUDNSAI`，说明进入了后续人机挑战。这个结果不应被写成“求解失败”，也不能为了好看而省略。

因此本文后面反复使用三个词：

- **纯算验证通过**：数学和编码检查通过；
- **传感器签发成功**：服务端接受载荷并给出 Token；
- **业务直接放行**：带 Token 回源得到真实业务内容。

---

## 2、完整网络链路总览

先把动态模式的骨架放在一起：

```text
GET https://join.pokemon.com/
  ← 200/403 "Pardon Our Interruption"
  ← Set-Cookie: visid_incap_*, incap_ses_*, 可能还有 nlbi_*
  ← HTML: scriptElement.src = "/随机词组/随机ID?s=随机串"
          │
          ▼
GET /随机词组/随机ID?s=随机串
  ← 约 830 KB 原始 Reese84 JavaScript
          │
          ▼
POST /随机词组/随机ID?d=join.pokemon.com
Content-Type: text/plain;charset=UTF-8
Body: {"f":"gpc"}
  ← "Base64 编码的签名 PoW 挑战"
          │
          ▼
在原始传感器中执行 PoW + 指纹采集 + bin1 编码
          │
          ▼
POST /随机词组/随机ID?d=join.pokemon.com
Body: {
  solution: {
    interrogation: {p, st, sr, cr, og},
    version: "stable"
  },
  old_token: null,
  error: null,
  performance: {...}
}
  ← {token, renewInSec, cookieDomain}
          │
          ▼
写入 reese84 Cookie，重新 GET 业务页面
  ← 直接放行 / 继续二次挑战
          │
          ▼
到期前续期：POST 旧 Token，或提交 old_token + 新 interrogation
```

静态后台模式骨架相同，但不一定真的执行 `gpc`。这次 Pokémon Center 的传感器直接提交 interrogation，`gpcSeen=false`。因此：

> **一个端点能响应 `{"f":"gpc"}`，不等于当前传感器一定强制消费 PoW。必须观察原始脚本是否发出 gpc，以及结果是否进入最终 p。**

---

## 3、入口页面：不要只找 `reese84` 字符串

### 3.1 第一次 GET 做什么

第一次请求不是简单地“看能否拿到 200”，它同时完成三件事：

1. 建立出口 IP、TLS、HTTP/2 与服务端风控状态；
2. 获取 Imperva 会话 Cookie；
3. 获取当前部署形态和传感器入口。

请求头应与所选浏览器 Profile 一致，例如：

```http
GET / HTTP/2
Host: join.pokemon.com
User-Agent: Mozilla/5.0 (<桌面平台>) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/<主版本>.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8
Accept-Language: <首选语言>,*;q=0.9
Sec-CH-UA: "<浏览器品牌>";v="<主版本>", "Chromium";v="<主版本>", "Not_A Brand";v="<次版本>"
Sec-CH-UA-Mobile: ?0
Sec-CH-UA-Platform: "<桌面平台>"
Upgrade-Insecure-Requests: 1
```

品牌、主版本、平台和语言均做脱敏。真正重要的是 UA、Client Hints、JS Profile 和 TLS 都描述同一个浏览器，而不是公开或固定某一台参考机器的身份。

### 3.2 会话 Cookie 链

常见 Cookie 包括：

| Cookie | 作用理解 | 实现上的要求 |
| --- | --- | --- |
| `visid_incap_*` | 较长期的访客标识 | 保存 domain/path，后续请求继续携带 |
| `incap_ses_*` | 当前会话标识 | 不要另起无状态请求 |
| `nlbi_*` | 负载均衡/节点关联状态 | 不应随意删除或跨会话复用 |
| `reese84` | ABP 传感器签发的风险状态 | 由签发响应写入，按续期周期维护 |

这些 Cookie 不是一个可以互相替代的列表。后续下载脚本、请求 gpc、提交载荷、回源业务，最好使用同一个 CookieJar 和同一出口。

### 3.3 两种脚本标签形态

静态页面通常是：

```html
<script src="/vice-come-Soldenyson-it-non-Banquoh-Chare-Hart-C" async></script>
```

动态拦截页则可能在 JavaScript 中赋值：

```javascript
scriptElement.src =
  "/Exeunt-the-To-plucke-own-what-withathe-now-Busin/" +
  "sNki0qhlT4q6gP2sYiLg6rA_VrhyZJWYsO1aL1i3hDA?s=wurScGXa";
```

提取器不能只匹配 `<script src>`，也不能粗暴地选最后一个 `.js`。实际实现需要同时支持：

- HTML `script[src=...]`；
- `scriptElement.src = "..."`；
- 绝对 URL 和相对路径；
- 无 `.js` 后缀的随机词组路径；
- 排除 `_Incapsula_Resource`、业务 bundle 和其他验证码脚本。

这里的路径由词组、随机 ID 和查询参数共同组成。**它是 URL，不是文件扩展名意义上的静态资源。**

---

## 4、下载传感器：GET 参数与 POST 参数不是一回事

得到脚本地址后，先按原样下载：

```http
GET /Exeunt-the-To-plucke-own-what-withathe-now-Busin/sNki...?s=wurScGXa HTTP/2
Referer: https://join.pokemon.com/
Accept: */*
Sec-Fetch-Dest: script
Sec-Fetch-Mode: no-cors
Sec-Fetch-Site: same-origin
```

返回的是高度混淆的 JavaScript。这次静态样本约 829 KB，动态样本约 842 KB，具体大小会随版本和内容变化。

### 4.1 一个非常容易写错的细节

假设脚本 URL 为：

```text
https://join.pokemon.com/Exeunt-.../sNki...?s=wurScGXa
```

那么：

```text
GET 传感器： /Exeunt-.../sNki...?s=wurScGXa
POST gpc：   /Exeunt-.../sNki...?d=join.pokemon.com
POST 载荷：  /Exeunt-.../sNki...?d=join.pokemon.com
POST 续期：  /Exeunt-.../sNki...?d=join.pokemon.com
```

POST 前要**剥离原始查询参数**，再追加 `?d=<当前脚本 host>`。

不能写成：

```text
/Exeunt-.../sNki...?s=wurScGXa&d=join.pokemon.com   # 不是当前实现使用的形式
```

也不能把页面 URL 的 query 原样复制到传感器端点。

### 4.2 保存原始脚本，而不是只保存反混淆结果

后续无论是补环境还是纯算，都需要同一份原始脚本来对齐：

- 动态常量；
- `st/sr`；
- 采集器版本；
- PoW 行为；
- `bin1` 编码和置换；
- 脚本 SHA-256 与运行时调试记录。

换了一份脚本，就应重新提取相关参数，不能拿旧脚本的 `st/sr` 或编码常量去配新脚本。

---

## 5、第一层协议分支：`{"f":"gpc"}`

向处理后的端点发送：

```http
POST /Exeunt-.../sNki...?d=join.pokemon.com HTTP/2
Content-Type: text/plain;charset=UTF-8
Origin: https://join.pokemon.com
Referer: https://join.pokemon.com/

{"f":"gpc"}
```

响应的外层是一个 **JSON 字符串**，不是直接的 JSON 对象：

```json
"eyJjIjoie1wi..."
```

客户端要执行两步：

1. `response.json()` 得到 Base64 字符串；
2. 对字符串做 Base64 解码，再解析外层 JSON。

外层大致是：

```json
{
  "c": "内层 JSON 字符串",
  "s": "服务端签名"
}
```

`c` 还需要再做一次 `JSON.parse()`，得到真正的 PoW 参数。

### 5.1 两种真实形态

静态/普通分支：

```json
{
  "t": 4294967295,
  "d": "759be4aa60d647a997afb81e1c84222e",
  "s": "00112233445566778899aabbccddeeff"
}
```

动态 BBS 分支：

```json
{
  "t": 4294967295,
  "m": "405593616050477237...",
  "i": "132772210553083868...",
  "a": "916356558246996429..."
}
```

解析器必须根据字段形状分派，而不是假设所有站都只有 `s/d/t`。

### 5.2 `gpcSeen` 为什么重要

实现里保留一个运行时标志：

```text
gpcSeen=true   原始传感器确实在沙箱中请求并消费了 PoW
gpcSeen=false  本次直接 interrogation，没有走 gpc 回调
```

这次动态 `join.pokemon.com` 为 `true`，Pokémon Center 与 Copa 当前样本为 `false`。

这个字段能避免一种常见误报：客户端预先向端点 POST 了一次 gpc，也拿到了合法响应，但原始传感器并没有用它。此时只能说“探测到了 PoW 能力”，不能说“已经验证了强制 PoW 链”。

---

## 6、PoW 形态一：24 字节消息的完整 SHA-1 匹配

普通分支的输入是 `s/d/t`：

- `s`：16 字节 seed 的十六进制字符串；
- `d`：20 字节目标摘要的十六进制字符串；
- `t`：上限或挑战参数，当前样本为 `4294967295`。

传感器对 nonce 的构造可以压缩为：

```text
message = seed[16] || uint32be(nonce) || uint32be(0)
digest  = SHA1(message)
accept  = digest == target[20]
```

消息长度恰好为：

```text
16 + 4 + 4 = 24 字节
```

Python 核心实现：

```python
def sha1_digest(seed_hex: str, nonce: int) -> bytes:
    seed = bytes.fromhex(seed_hex)
    message = seed + nonce.to_bytes(4, "big") + bytes(4)
    return hashlib.sha1(message).digest()
```

穷举时：

```python
for nonce in range(max_nonce):
    if sha1_digest(seed, nonce) == bytes.fromhex(target_hex):
        break
```

### 6.1 不是“前导零难度”

很多 PoW 的形式是：

```text
hash 前面必须有 N 个 0
```

这里不是。它要求 SHA-1 的五个 32 位 word，也就是 **20 字节全部匹配**。这与传感器的单块 SHA-1 实现一致：24 字节消息后补 `0x80`，最终长度字段为 `192 bit`。

服务端还使用 `t=4294967295`，传感器本身有搜索预算。客户端实现应保留上限和超时，不应把 PoW 写成没有退出条件的死循环。

### 6.2 输出对象

普通分支最终交给采集器的结构为：

```json
{
  "h": 12345,
  "t": 37,
  "i": "原始 gpc Base64",
  "e": null,
  "w": null
}
```

其中：

- `h`：找到的 nonce；
- `t`：计算耗时；
- `i`：原始挑战字符串；
- `e`：错误；
- `w`：BBS 分支使用，这里为空。

---

## 7、PoW 形态二：BBS 大整数前驱

动态拦截的挑战为 `m/i/a`，本次样本中三者都是约 1024 bit 的十进制整数，字符串长度约 308～309 位。

### 7.1 精确算法

传感器执行：

```javascript
next = state * state % modulus;

if (next === target) {
  answer = state;
}
```

对应 Python：

```python
state = int(challenge["i"])
modulus = int(challenge["m"])
target = int(challenge["a"])

for _ in range(max_iterations):
    following = state * state % modulus
    if following == target:
        w = state
        break
    state = following
```

注意返回的是**当前前驱 `state`**，不是刚算出来的 `following`。

### 7.2 本地验证

找到 `w` 后，必须验证：

```python
pow(w, 2, modulus) == target
```

这是完全独立的数学验证，不需要调用 Imperva。

真实动态样本的结果：

```text
challenge variant  dynamic
answer digits      309
Python elapsed     0.29 s
verified           true
input preserved    true
```

另一次端到端运行约 0.33 秒，与传感器约 211 ms 的 PoW 耗时同量级。

### 7.3 输出对象

BBS 分支把答案放在 `w`，而不是 `h`：

```json
{
  "h": null,
  "t": 290,
  "i": "原始 gpc Base64",
  "e": null,
  "w": "1209100168366443378902461098105097878345..."
}
```

整个对象随后作为指纹数据的一部分写入 `bin1`，不是另加一个 HTTP 请求头。

### 7.4 为什么不能只验证签名外层

`gpc` 外层带有服务端签名，但客户端没有私钥，不能声称离线验证了服务端 HMAC。客户端能做的是：

1. 校验 Base64/JSON 结构；
2. 校验字段类型和数值范围；
3. 求出 SHA-1 或 BBS 答案；
4. 验证数学关系；
5. 把原始挑战和答案交给传感器；
6. 最终由服务端验签整个 interrogation。

**能验证数学答案，不等于拥有服务端私钥。**这两个概念应该分开。

---

## 8、补环境主链：没有 Chromium，不等于没有浏览器语义

这次第一层采用：

```text
Python curl_cffi
  ├── Chrome TLS / HTTP2
  ├── CookieJar
  ├── 代理出口
  ├── GET 页面 / GET 脚本
  ├── POST gpc
  ├── POST interrogation
  └── GET 业务回源

Node VM + JSDOM
  ├── 执行原始传感器
  ├── 主 window 与隐藏 iframe
  ├── DOM / navigator / screen
  ├── Canvas / WebGL / Audio
  ├── XHR 拦截
  └── 输出 interrogation JSON
```

这里 JSDOM 只提供宿主语义，**不启动 Chromium，不渲染真实页面，也不自行访问目标站网络**。

### 8.1 为什么不让 JSDOM 自己联网

如果 Node 自己请求 gpc、Python 又请求业务页，很容易出现：

- 出口 IP 不一致；
- TLS 指纹不一致；
- Cookie 分裂；
- 请求头不一致；
- 同一个挑战跨两个 Session。

因此网络统一由 Python 负责，沙箱只消费已经获取的挑战，并产出待提交载荷。

---

## 9、隐藏 iframe：不是可选项，而是执行链的一部分

Reese84 会创建隐藏 iframe，利用子 `window` 的原生环境执行探测。

### 9.1 脚本先在主 DOM 找自己

真实传感器会按原始 `src` 查找脚本标签：

```html
<script src="/vice-come-Soldenyson-it-non-Banquoh-Chare-Hart-C" async></script>
```

第一次只给 JSDOM 一个空 HTML，虽然 JS 能执行，但传感器直接报：

```text
Unable to find a challenge script with `src` attribute ...
```

所以创建 DOM 时要把当前脚本的路径和 query 原样放进去。动态脚本的 `?s=...` 也不能漏。

### 9.2 主 window 和子 realm 都要 Hook

只在主 `window` 上替换 XHR 不够。传感器会在 iframe 的 realm 里创建：

```javascript
const child = iframe.contentWindow;
const xhr = new child.XMLHttpRequest();
```

实现需要拦截：

```javascript
HTMLIFrameElement.prototype.contentWindow
HTMLIFrameElement.prototype.contentDocument
```

获得子 realm 后，再安装：

- `navigator` 和屏幕属性；
- Canvas/WebGL/Audio；
- XHR；
- `fetch`；
- 错误与 Promise rejection 监听。

真实执行日志中能看到：

```text
realm: https://www.pokemoncenter.com/
create iframe
iframe load
realm: about:blank
XHR open: POST ...?d=www.pokemoncenter.com
XHR send: {"solution":{"interrogation":...
```

这说明请求确实来自传感器，而不是客户端凭空构造了一份 JSON。

### 9.3 XHR 状态机不能省

补环境时还遇到一个很具体的问题：如果只保存 `open()` 的参数、不调用原生 `open()`，后续 `setRequestHeader()` 会发现 XHR 仍处在 `UNSENT`，异常又被传感器内部捕获，于是日志里只有不断重试的 `open`，永远没有 `send`。

正确做法是：

```javascript
xhr.open = function (method, url, async = true) {
  NativeXHR.prototype.open.call(this, method, url, async);
  // 保存 method/url，随后只拦截 send
};
```

原生 `open()` 负责推进到 `OPENED`，自定义 `send()` 负责接管网络。这个小细节比盲目补几十个 `window.xxx = {}` 更关键。

---

## 10、指纹采集面：最终要进入 bin1 的不只是 UA

不同版本的采集器会有差异，当前主要覆盖：

### 10.1 navigator 与浏览器身份

```text
userAgent
appVersion
language / languages
platform
vendor
hardwareConcurrency
deviceMemory
webdriver
maxTouchPoints
cookieEnabled
plugins
connection
permissions
pdfViewerEnabled
```

这些属性不能只考虑值，还要考虑属性出现在实例还是原型、描述符是否可枚举、函数 `toString` 是否像原生实现。

### 10.2 屏幕和窗口

```text
screen.width / height
screen.availWidth / availHeight
screen.colorDepth / pixelDepth
window.innerWidth / innerHeight
window.outerWidth / outerHeight
devicePixelRatio
screen.orientation
document.visibilityState
document.hasFocus()
```

一种常见的桌面 Profile 形状如下，具体像素值用 `W/H` 脱敏：

```text
screen = <W> × <H>
avail  = <W> × <H - 系统栏高度>
inner  = <W> × <H - 系统栏与浏览器栏高度>
DPR    = <设备像素比>
```

例如应满足 `H > availHeight > innerHeight`，而不是把三组值都填成同一个分辨率。具体值必须与真实参考环境一致，也不要无依据地给所有站都套同一组窗口尺寸。

### 10.3 Canvas 2D

需要提供：

- `getContext("2d")`；
- 文本测量；
- 填充、路径、渐变；
- `getImageData`；
- `toDataURL`；
- 字体和绘制状态的合理默认值。

当前沙箱里的 Canvas 是确定性的宿主实现，适合跑通协议；如果追求更接近真实 Chrome 的分数，应改为录制并回放真实 GPU/字体环境下的结果。

### 10.4 WebGL

传感器会询问：

- vendor / renderer；
- WebGL 版本和 GLSL 版本；
- `UNMASKED_VENDOR_WEBGL` / `UNMASKED_RENDERER_WEBGL`；
- 扩展列表；
- 最大纹理尺寸、精度、缓冲区参数；
- `getContextAttributes()`；
- `getShaderPrecisionFormat()`。

这里最容易出现跨平台矛盾：UA 声称是桌面平台 A，WebGL 却报另一个操作系统上的独显；或者 UA 是 Chromium 系浏览器，WebGL 扩展列表却像 Safari。具体操作系统、CPU/GPU 厂商、型号和渲染器字符串均属于参考设备指纹，本文不公开。

### 10.5 Audio、时间和其他宿主特征

还包括：

- `AudioContext` / `OfflineAudioContext`；
- oscillator、compressor、analyser；
- `performance.now()` 和任务耗时；
- `window.chrome`；
- 插件和 PDF Viewer；
- iframe 的原型链与原生对象；
- 元素 `getBoundingClientRect()`；
- 页面 readyState、load 事件；
- JS 异常栈和异步行为。

补环境的目标不是“每个 API 都有值”，而是**这些值组合起来像同一台正常浏览器**。

---

## 11、interrogation envelope：真实 stable 与旧资料的差异

当前动态样本的真实结构可以概括为：

```json
{
  "solution": {
    "interrogation": {
      "p": "YmluMZTaSdiVwKj+sKIn7n5QirUhq6lVqitDjB+6i9v...",
      "st": 1797315570,
      "sr": 2454597356,
      "cr": 698343037,
      "og": 2
    },
    "version": "stable"
  },
  "old_token": null,
  "error": null,
  "errors": [],
  "performance": {
    "1030820235": 332,
    "4203433130": 211,
    "total": 340
  }
}
```

旧资料常见：

```json
{
  "solution": {
    "interrogation": {
      "p": "...",
      "st": 1744612535,
      "sr": 1311868517,
      "cr": 762239378,
      "og": 1
    },
    "version": "beta"
  },
  "old_token": null,
  "error": null,
  "performance": {
    "interrogation": 142
  }
}
```

两者都要兼容，不能拿旧版 schema 把当前 stable 误杀。

| 字段 | 当前实测语义 | 构造/验证要点 |
| --- | --- | --- |
| `p` | 指纹、PoW、会话参数经过 bin1 序列化与编码后的密文 | 不同脚本和指纹长度不同，Base64 前缀常解为 `bin1` |
| `st` | 当前 stable 中通常是与脚本绑定的参数 | 同一脚本重复执行不变，不要强制每次取当前时间 |
| `sr` | 脚本绑定的 32 位参数 | 同一脚本重复执行不变，与 `cr` 一起参与编码初始化 |
| `cr` | 30 位随机编码种子 | `(Math.random()*2^30)|0`，不是 p 的 CRC |
| `og` | 生成/来源模式 | 当前 stable 常见 `2`，旧版可为 `1` |
| `version` | 协议版本 | 当前常见 `stable`，旧版常见 `beta` |
| `old_token` | 上一次签发的 Token | 首次为 `null`，完整续期时携带旧值 |
| `error/errors` | 客户端执行错误状态 | 正常样本中按原始脚本保留 |
| `performance` | 采集和 PoW 等任务耗时 | stable 可能是随机任务键 + `total`，不只有固定 `interrogation` |

---

## 12、`st/sr`：为什么不能简单写成 `time.time()` 和随机数

对同一份缓存传感器重复执行，观察到：

```text
st = 1797315569   每次相同
sr = 4069763094   每次相同
cr                 每次变化
```

这说明当前 stable 中 `st/sr` 与脚本生成/绑定有关，不是客户端执行时才产生。

### 12.1 CDN 缓存造成的时间差

一次实际运行中：

```text
当前 Unix 时间       1797316522
脚本内 st            1797315569
差值                 约 953 秒
```

另一次静态站测试差值约 569 秒。服务端仍接受载荷并签发 Token。

因此把 `st` 强校验为“与当前时间相差不超过 300 秒”会误杀合法脚本。当前实现保留 30 分钟有限窗口，同时承认最终时效性由服务端判定。

### 12.2 纯算参数对象

Python 侧把参数定义成：

```python
@dataclass(frozen=True)
class InterrogationParameters:
    st: int
    sr: int
    cr: int
    og: int = 2
```

新生成时只更新 `cr`：

```python
params = InterrogationParameters(
    st=script_bound_st,
    sr=script_bound_sr,
    cr=secrets.randbits(30),
    og=2,
)
```

`st/sr` 则来自当次脚本提取结果。这样既保留脚本绑定，又避免每次执行使用完全相同的编码输入。

---

## 13、`cr`：30 位种子，而不是密文校验和

当前传感器的精确表达式为：

```javascript
cr = (Math.random() * 1073741824) | 0;
```

`1073741824 = 2^30`，所以结果范围是：

```text
0 <= cr < 1073741824
```

Python 等价实现：

```python
cr = secrets.randbits(30)
```

一组真实轨迹：

```text
Math.random() = 0.5591536648154444
× 2^30        = 600386675.9552199
| 0           = 600386675
```

因此 `cr=600386675`。

**它不是根据最终 p 反算的 CRC32。**它会参与后续编码，改变 p；把 `cr` 写成 `crc32(p)` 是把两个不同用途混在了一起。

---

## 14、编码初始化：`CRC32(ASCII(cr || sr))`

已确认的一步是：

```python
seed_crc = zlib.crc32(f"{cr}{sr}".encode("ascii"))
```

注意是十进制字符串直接连接，没有分隔符。

例如：

```text
cr = 600386675
sr = 4069763094
ASCII input = "6003866754069763094"
CRC32       = 3243552935 = 0xc154b0a7
```

这个值是编码初始化材料的一部分。**不能未经证明就直接说 PRNG 的 `x` 就等于这个 CRC。**后续状态初始化还需要继续按脚本追踪。

这个区别很重要：纯算不是找到几个看起来相关的公式就拼起来，而是要证明每个值在数据流里的位置。

---

## 15、PRNG：复现 JS 的 32 位有符号语义

当前编码层使用的双状态 PRNG 可以概括为：

```javascript
t = x ^ (x << 23);
t ^= t >> 17;
t ^= w ^ (w >> 26);
x = w;
w = (w + t) >>> 0;
output = w & 0xff;
```

Python 版：

```python
MASK = 0xffffffff

def int32(value):
    value &= MASK
    return value - 2**32 if value >= 2**31 else value

def prng_step(x, w):
    x = int32(x)
    w = int32(w)
    t = int32(x ^ int32(x << 23))
    t = int32(t ^ (t >> 17))
    t = int32(t ^ w ^ (w >> 26))
    next_w = (w + t) & MASK
    return w & MASK, next_w, next_w & 0xff
```

### 15.1 `>>` 不是 `>>>`

JavaScript 中：

- `>>` 是有符号算术右移；
- `>>>` 是无符号逻辑右移。

Python 整数没有固定宽度，所以必须先转成 int32，再做右移。漏掉这一步，结果可能在最初几个状态还接近，后续密钥流完全偏离。

### 15.2 黄金测试

用一个 JavaScript 运行时生成固定向量：

```text
输入 x = 0x12345678
输入 w = 0x0badf00d
输出 x = 195948557
输出 w = 826777978
输出 byte = 122
```

Python 的 `prng_step()` 必须返回完全相同的三个值。这样的测试不依赖网络，能在传感器换版后迅速判断“是 PRNG 语义错了，还是上游初始化变了”。

---

## 16、`p` 的完整构造：bin1 → 置换 → PRNG/XOR → 旋转 → Base64

把目前确认的数据流放在一起：

```text
环境指纹
  + 当前页面/脚本绑定参数
  + PoW {h,t,i,e,w}
  + cr / sr 等编码输入
          │
          ▼
    bin1 二进制序列化
          │
          ▼
  动态 for/while 字节复制、交换、交错、位置置换
          │
          ▼
  CRC 初始化 + 双状态 PRNG + XOR / 分组链
          │
          ▼
    30 字节分组 XOR 链
          │
          ▼
  每字节循环左移 7 位
          │
          ▼
       标准 Base64
          │
          ▼
           p
```

### 16.1 为什么解 Base64 后能看到 `bin1`

当前样本中：

```python
base64.b64decode(p)[:4] == b"bin1"
```

例如：

```text
p prefix = YmluMZTaSdiV...
```

`YmluMQ==` 对应的正是 `bin1`。这说明当前编码输出保留了明文头，而不是把整个文件当作不可区分随机密文。

不同模式下 `p` 的长度变化很大：

```text
静态样本约 19～25 KB 字符
动态样本一次约 31 KB 字符
最终一次动态样本为 28600 字符
```

长度差异来自指纹字段、PoW 原始挑战、序列化结构和编码结果，不应该把“几千字符”写成所有站点的固定标准。

### 16.2 PoW 如何进入 p

PoW 结果对象：

```json
{
  "h": null,
  "t": 211,
  "i": "原始 gpc Base64",
  "e": null,
  "w": "BBS 答案"
}
```

被序列化进 bin1。原始 `i` 保留了完整挑战，外层签名和内层 `c` 都还在其中；经过后续 XOR 与编码后，Base64 解码字节里通常看不到整段明文。

所以动态 PoW 的验证链是：

```text
服务端发 m/i/a + 签名
  → 客户端求 w
  → {h:null,t,i,e,w} 写入 bin1
  → bin1 编码成 p
  → 服务端解 p、检查 w 和挑战绑定
```

### 16.3 末段字节旋转

已确认的末段变换是每字节循环左移 7 位：

```python
def rotate_left_7(data):
    return bytes(((b << 7) | (b >> 1)) & 0xff for b in data)
```

测试向量：

```text
输入  00 01 80 ff
输出  00 80 40 ff
```

随后再使用标准 Base64 字母表和 padding。

### 16.4 目前纯算的准确边界

已经纯 Python 化：

- 两种 PoW；
- `st/sr/cr/og` 的语义和生成；
- `CRC32(cr||sr)`；
- PRNG 步进；
- 末段旋转与 Base64；
- 最终 envelope。

仍由原始传感器计算：

- 完整环境采集；
- bin1 全字段 writer；
- PRNG 另一个初态的完整来源；
- 所有动态位置置换和中间编码步骤。

下一步合理做法不是重写整个 830 KB 混淆脚本，而是让原始采集器输出 `bin1` 明文缓冲，用同一 `cr + sr + bin1 + p` 做逐字节 golden 回归，再逐段把编码器搬进 Python。

---

## 17、提交 interrogation：请求体和请求头都要像传感器

构造好载荷后：

```http
POST /Exeunt-.../sNki...?d=join.pokemon.com HTTP/2
Content-Type: text/plain;charset=UTF-8
Accept: application/json; charset=utf-8
Origin: https://join.pokemon.com
Referer: https://join.pokemon.com/
Sec-Fetch-Dest: empty
Sec-Fetch-Mode: cors
Sec-Fetch-Site: same-origin
Cookie: visid_incap_*=...; incap_ses_*=...
```

body 使用紧凑 JSON：

```python
json.dumps(payload, separators=(",", ":"))
```

避免默认 Python JSON 加入多余空格，虽然 JSON 语义相同，但保持与 `JSON.stringify()` 一致更便于抓包对照。

### 17.1 本地提交前验证

在真正消耗一次请求之前，先检查：

```text
solution.interrogation 必须存在
p 必须是非平凡字符串
st/sr/cr 必须是整数
sr 必须是 uint32
cr 必须落在 stable 的 30 位范围
og 必须是支持的值
version 必须是 stable 或 beta
performance 必须是对象，并有可识别的耗时
st 与本地时间偏差在允许窗口内
```

注意本地校验器也应该跟版本走：stable 的 `performance` 是随机任务键加 `total`，旧版则可能是固定 `interrogation`。如果只接受后者，真实 stable 载荷会在提交前被本地误杀。

### 17.2 服务端响应

成功响应：

```json
{
  "token": "3:<Base64 段>:<后续签名/加密状态段>",
  "renewInSec": 876,
  "cookieDomain": ".pokemon.com"
}
```

Token 可能包含多个冒号分段，不能简单假设永远只有三段。基础校验只检查：

- 第一段为数字版本；
- 第二段是合法 Base64；
- 后续签名状态存在；
- `renewInSec` 可转为合理整数；
- domain 为空时回退到当前 host 或续期前的 domain。

Token 的私钥签名仍由服务端验证，客户端不伪造它。

---

## 18、Cookie 挂载：同名不同 domain 会制造重复 Cookie

签发接口可能同时做两件事：

1. JSON 返回 `token`；
2. 响应头 `Set-Cookie: reese84=...`。

如果客户端又机械地按 `cookieDomain` 写一次，CookieJar 中可能出现：

```text
name=reese84 domain=www.pokemoncenter.com path=/
name=reese84 domain=.www.pokemoncenter.com path=/
```

两者文本不同，但实际匹配同一个 host。下一次请求可能重复携带两个 `reese84`。

正确做法：

```python
for cookie in list(jar):
    if cookie.name == "reese84":
        delete_exact(cookie.domain, cookie.path, cookie.name)

jar.set("reese84", token, domain=cookie_domain, path="/")
```

本次使用 `curl_cffi` 时还遇到 API 差异：

```python
# curl_cffi 外层 Cookies.clear() 与标准库签名不同
session.cookies.jar.clear(domain, path, name)
```

最终用单元测试验证：预先放入两个等价 domain 的 `reese84`，替换后必须只剩一个，且值是新 Token。

---

## 19、业务回源：Token 成功不等于人机挑战结束

回源时至少携带：

```text
reese84
visid_incap_*
incap_ses_*
nlbi_*（如果服务端下发）
```

验证器不能只看 HTTP 200，因为 Imperva 可能用 200 返回挑战 HTML；也不能只看状态码，因为后续二次挑战可能是 403。

当前识别的挑战信号包括：

```text
Pardon Our Interruption
Please enable JS and disable any ad blocker
Incapsula incident ID
CWUDNSAI=
```

回源结果记录：

```json
{
  "url": "https://join.pokemon.com/",
  "status": 403,
  "bytes": 966,
  "challenge": true,
  "accepted": false
}
```

这里 `accepted=false` 的含义是“业务尚未直接放行”，不是“Token 无效”。

### 19.1 为什么会继续出现 hCaptcha

服务端综合考虑：

- Token 内的风险状态；
- 出口 IP 信誉；
- TLS/HTTP2 与 JS Profile 一致性；
- Cookie 链连续性；
- 请求频率与行为；
- 站点当前风控策略。

所以一个完全合法的传感器载荷仍可能被要求做人机验证。反过来，低风险 IP 在 Token 尚未参与时也可能直接返回 200。

最可靠的对照是：

| 变量 | 目的 |
| --- | --- |
| 同一出口，不带 Token | 建立业务挑战基线 |
| 同一出口，带刚签发 Token | 观察风险状态是否改善 |
| 同一出口，篡改 Token | 判断业务是否检查 Token 内容 |
| 换出口，重复以上三组 | 区分 IP 信誉与 Token 的贡献 |

本次主要证明了签发链，业务回源仍进入二次挑战。没有用单组“有 Token 后 200”去掩盖这些变量。

---

## 20、续期：Cookie 30 天，不代表服务端认可 30 天

签发响应里的：

```json
{"renewInSec": 876}
```

才是客户端调度续期的主要依据。Cookie 自身的 `Expires` 或 `Max-Age` 可能远长于此。

### 20.1 stable 快速续期

实测 stable 传感器会先单独 POST 旧 Token，body 是 JSON 字符串：

```json
"3:HivLWp7uxg+zyrPlsxKQAA==:..."
```

服务端返回：

```json
{
  "token": "3:...",
  "renewInSec": 739,
  "cookieDomain": null
}
```

另一次返回 `renewInSec=860`，Token 字符串没有变化。因此：

- 不能假设每次续期都产生不同字符串；
- `cookieDomain=null` 时沿用旧 domain；
- HTTP 200 + 合法 Token + `renewInSec` 才是主要判据。

### 20.2 完整重采续期

旧 Token 过期或需要重采时，走：

```json
{
  "solution": {
    "interrogation": {
      "p": "...",
      "st": 1797315570,
      "sr": 2454597356,
      "cr": 698343037,
      "og": 2
    },
    "version": "stable"
  },
  "old_token": "旧 Token",
  "error": null,
  "performance": {"total": 123}
}
```

`old_token` 把新载荷与前一次风险状态连接起来。不要把首次获取和续期都写成 `old_token=null`。

### 20.3 调度建议

不必等到最后一秒：

```text
renew_at = issued_at + renewInSec - 安全余量
```

安全余量用于覆盖网络延迟、进程调度和偶发重试。续期必须沿用同一出口、CookieJar、UA 与 Profile，否则即使算法正确，也可能因为会话漂移而被降级。

---

## 21、TLS 与 HTTP/2：跨层一致性不是附加项

Reese84 的 `p` 再正确，网络层也不能暴露成另一个客户端。

### 21.1 需要一致的部分

```text
TLS ClientHello
  ├── cipher suites
  ├── extensions
  ├── supported versions / curves
  ├── ALPN
  └── GREASE 行为

HTTP/2
  ├── SETTINGS
  ├── WINDOW_UPDATE
  ├── 伪头顺序
  ├── header 顺序
  └── 连接复用行为

JavaScript Profile
  ├── UA / Client Hints
  ├── platform
  ├── WebGL
  ├── 屏幕与窗口
  └── 语言与时区
```

如果 TLS 像 Python/Go，UA 说 Chrome，WebGL 又像另一台设备，就会增加风险。

### 21.2 本次实现的边界

这次用 `curl_cffi` 的 Chrome impersonation 维持协议连接，与之前 Akamai/DataDome 文章中的 Go `utls + fhttp` 旁车不同。它减少了进程数量，但仍要验证所选版本的：

- TLS 指纹；
- HTTP/2 帧；
- 代理兼容性；
- Cookie 行为；
- 请求头顺序。

**更换 HTTP 库不是形式问题，它可能直接改变服务端看到的客户端身份。**

---

## 22、完整代码结构：主链与纯算子链如何配合

项目按职责拆开：

```text
reese84/
├── runtime/solve.mjs
│   ├── JSDOM 环境
│   ├── iframe realm Hook
│   ├── Canvas/WebGL/Audio
│   └── XHR/fetch 捕获
├── src/reese84/client.py
│   ├── 页面与脚本下载
│   ├── gpc
│   ├── interrogation 提交
│   ├── Token/Cookie
│   ├── 业务回源
│   └── 两种续期
├── src/reese84/pow.py
│   └── gpc Base64/JSON 与两种挑战结构
├── src/reese84/pow_solver.py
│   ├── SHA-1 求解与验证
│   └── BBS 求解与验证
├── src/reese84/pure.py
│   ├── st/sr/cr/og
│   ├── CRC32
│   ├── PRNG
│   └── 字节旋转与 envelope
├── src/reese84/validation.py
│   └── stable/beta 本地结构与时钟校验
└── tests/
    ├── Python 协议与黄金测试
    └── Node DOM/iframe/续期测试
```

一次调用的职责边界是：

```python
client = Reese84Client("https://join.pokemon.com/")
solution = client.solve(verify=False)

pure = solve_pow(solution.pow)
assert verify_pow(solution.pow, pure)
```

补环境主链负责产出真实 `p`；`solve_pow()` 则**独立从同一挑战再算一次**，验证纯算法，不是从沙箱结果里把答案抄回来。

---

## 23、测试结果：哪些是真数据，哪些只是本地断言

当前本地测试：

```text
18 个 Python 测试通过
3 个 DOM 沙箱测试通过
```

覆盖：

- 静态与动态脚本 URL 提取；
- POST query 剥离；
- PoW 外层/内层解析；
- SHA-1 24 字节消息；
- BBS 前驱和错误答案拒绝；
- `st/sr/cr` 范围；
- 真实 `cr||sr` CRC 向量；
- PRNG JavaScript 黄金向量；
- 字节左旋 7 位；
- stable/beta envelope；
- Cookie 去重；
- iframe 内 gpc 与 interrogation；
- `old_token` 恢复。

线上实测：

| 验证 | 结果 |
| --- | --- |
| Pokémon Center 静态传感器 | 成功签发，`renewInSec` 实测为 880 |
| Copa 静态路径对照 | 成功签发，实测出现 865/897 等续期值 |
| `join.pokemon.com` 动态传感器 | `gpcSeen=true`，成功签发 |
| 动态 PoW | 309 位答案，纯 Python 约 0.29～0.33 秒，数学验证通过 |
| 最终一次动态载荷 | `p=28600` 字符，`version=stable`，`renewInSec=876` |
| stable 快速续期 | HTTP 200，合法 Token，Cookie 最终只有一个 |
| 业务回源 | 当前出口仍可能进入 403 二次人机挑战 |

这里最有价值的不是“所有数字都漂亮”，而是**每个数字对应一个明确判据**。没有业务 200，就把签发和放行分开写。

---

## 24、旧资料中最容易误导实现的五个结论

### 24.1 “st 永远是当前 Unix 秒”

当前 stable 不一定。它可能是脚本绑定值，CDN 缓存让它比执行时间早十几分钟。

### 24.2 “cr 是 p 的 CRC32”

当前精确表达式是 `(Math.random()*2^30)|0`，它是编码输入种子。`CRC32(cr||sr)` 是另一步初始化。

### 24.3 “PoW 就是 SHA-1 找前导零”

普通分支是完整 SHA-1 匹配；动态分支还可能是 BBS 大整数前驱。

### 24.4 “version 永远是 beta，performance 永远只有 interrogation”

当前 stable 很常见，耗时对象可能是随机任务键加 `total`。

### 24.5 “返回 token 就代表业务通过”

Token 签发与业务边缘放行是两层。后续 hCaptcha、403、IP 信誉和 Cookie 链仍会影响最终结果。

---

## 25、纯算继续推进的路线

下一步可以把工作拆成三个可独立验收的阶段。

### 25.1 阶段 A：冻结 bin1 输入输出

让原始传感器在编码前导出：

```text
script SHA256
st / sr / cr
bin1 原始 bytes
最终 p
```

纯 Python 逐段执行置换、PRNG 和 XOR，要求：

```text
mine.length == sensor.length
mine == sensor  // 全字节一致
```

### 25.2 阶段 B：把动态循环变成提取器，而不是样本常量

动态 `for/while` 循环不能按当前样本硬编码。需要从 AST 中按角色抽取：

- 循环顺序；
- 源/目标数组；
- 读写下标；
- 步长；
- 交换/复制/交错操作；
- 状态变量。

每次换脚本重新生成编码计划，Python 只负责执行计划。

### 25.3 阶段 C：固定 Profile 的 bin1 writer

最后再把完整采集与序列化搬出 JS：

```text
Profile → 指纹字段树 → bin1 bytes → 编码计划 → p
```

验收仍然用同输入逐字节对照，而不是“发出去有 Token 就算完成”。这样才能知道是纯算完全等价，还是服务端碰巧容忍了某种简化结构。

---

## 26、总结

Reese84 的核心不是某一个神秘加密函数，而是一条连续的状态链：

```text
入口 Cookie
  → 动态脚本与其绑定参数
  → gpc 签名挑战
  → SHA-1 或 BBS PoW
  → iframe 中的环境指纹
  → bin1 序列化与编码
  → p/st/sr/cr/og
  → Token 签发
  → Cookie 挂载
  → 续期
  → 业务边缘二次裁决
```

这次已经确认并实测：

1. **动态拦截链完整跑通**：原始传感器真实消费 gpc，生成 interrogation 并获得 Token；
2. **两种 PoW 都能纯 Python 计算和验证**：普通 SHA-1 是 24 字节消息的完整摘要匹配，动态 BBS 是模平方前驱；
3. **stable 参数语义得到纠正**：`st/sr` 与脚本绑定，`cr` 是 30 位编码种子，`og=2`、`version=stable` 是当前真实形态；
4. **补环境不是空壳**：脚本自定位、隐藏 iframe、原生 XHR 状态机、Canvas/WebGL/Audio 和网络拦截都必须成立；
5. **续期存在快速路径**：stable 可直接 POST 旧 Token，字符串可能不变，Cookie 30 天不等于新鲜度 30 天；
6. **成功必须分层**：纯算正确、Token 签发、业务直接放行是三个不同结论；
7. **纯算边界要说实话**：完整 bin1 writer 与全部动态置换仍在原始传感器中，当前是“补环境主链 + 已验证纯算子链”，不是完整的全 Python bin1 重写。

如果只用一句话概括这套实现：

> **先用原始传感器拿到一条被 Imperva 接受的真实基线，再把 PoW、参数和编码器逐段搬出浏览器语义；每一步都用数学公式、黄金向量和真实签发三重证据验收，而不是只看最后有没有 Cookie。**

---

**免责声明**：本文内容仅供安全研究与技术学习交流，请勿用于任何非法用途。因使用本文信息导致的后果由使用者自行承担。

| © White's Blog | [haloowhite.com](https://haloowhite.com) | [Telegram @haloowhite](https://t.me/haloowhite) |
