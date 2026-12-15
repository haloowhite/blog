---
layout: post
title: "有手就行系列：DataDome 2026 版：一个编码器打通三条链路，和一次把「拿到 cookie=成功」证伪的对照实测"
date: 2026-11-30
categories: [逆向, DataDome]
tags: [有手就行系列, 逆向, DataDome, Bot Protection, tags.js, interstitial, captcha, plv3, Proof of Browser, 纯算, 补环境, happy-dom, TLS指纹, HTTP2指纹]
description: "2026 下半年 DataDome 的完整链路：一方域名部署下的 tags.js(/js/)、interstitial、captcha 三条链路共用同一个编码器（xorshift32 keystream + 计数器 + 二次异或 + 自定义 6-bit 表），只差 cfgSeed 与合成字段名，逐字节验证一致；happy-dom 补环境回放真实 Chrome 的 216 个信号；uTLS 旁车做 TLS/HTTP2 指纹。重点是一组把「拿到 datadome cookie 就算成功」证伪的对照实测——/js/ 对空/垃圾/截半 payload 一律回 200 + cookie；跨家用 IP 与 10 个住宅出口交错对照，伪造 cookie 与有效 cookie 的放行率完全相同，放行由出口 IP 信誉 + 每请求节奏决定。datadome cookie 是分数载体，不是二元通行证。顺带赶上一次版本换壳（5.11.5→5.12.0），用冻结常量对新 bundle 仍逐字节一致。"
faq:
  - q: "DataDome 的纯算能做到什么程度？"
    a: "加密层能做到逐字节等价：tags.js 的 jspl、interstitial 的 payload、captcha 的 ddCaptchaEncodedPayload 三者由原生 codec 重算，和官方 bundle 在冻结时钟下整串一致（离线可验证，一个请求都不花）。但「算出一个服务端接受的 cookie」并不等于「能访问受保护页面」——见下一条。"
  - q: "/js/ 返回 200 + datadome cookie，是不是就算过了？"
    a: "不是，这是最大的坑。实测把空串、等长随机垃圾、截半的 jspl 发给 /js/，一律返回 200 + 一个 128 字符的 datadome cookie。也就是说 /js/ 对谁都发 cookie，「拿到 cookie」根本不是正确性判据。cookie 里编码的是服务端给你的分数，不是一张通行证。"
  - q: "那纯算出来的 cookie 到底有没有用？"
    a: "在我能拿到的所有出口上（家用 IP + 10 个住宅代理出口），没能证明它单独有用。做了严格对照：同一受保护 URL，交错发有效 cookie 和伪造 cookie，两者放行率完全相同（各 2/4），放行与否严格按请求节奏交替（奇数挑战、偶数放行），与 cookie 内容无关。结论是 DataDome 不做逐请求的 cookie 签名校验，放行主要看出口 IP 信誉和行为/时序。"
  - q: "bundle 换版之后纯算会不会立刻失效？"
    a: "这次正好赶上线上从 5.11.5 升到 5.12.0：编码器入口被重命名、两个参数互换、keystream 函数换了名字。但都是换壳——常量、字母表、种子推导没动。用旧版本冻结下来的常量对新 bundle 逐字节复验仍然 IDENTICAL。需要动的只是抽取器/验证器的几个源码锚点，不是算法。"
  - q: "不用浏览器，TLS 这关怎么过？"
    a: "所有请求走一个 Go 旁车（utls 指定 ClientHello、fhttp 指定 HTTP/2 的 SETTINGS/窗口/伪头顺序），复刻 Chrome 的 TLS 与 h2 行为（含每次连接打乱扩展顺序 + 随机 GREASE）。另外住宅代理要用 https 代理端点（CONNECT over TLS），实测普通 http 代理的 CONNECT 会被网关中止。"
---

## 0、背景介绍

这个月连写了两篇「有手就行系列」：月初的《Cloudflare Turnstile / 5s 盾》把纯算（Rust）和补环境（Node + happy-dom + Go TLS 旁车）两条路拆了一遍，月底的《Akamai Bot Manager（SBSD + _abck）》又拆了一家，还做了一组「合法 vs 伪造」的强校验对照。这篇收第三家：**DataDome**——你在不少奢侈品电商、票务、球鞋站点上遇到的那套，特征是一个长条形 `datadome` cookie。

本来这篇想顺着前两篇的调子写「纯算又通一家」。但在收尾做验证的时候，被一个很基本的问题卡住了，也正是这篇最值得写的地方：

> **我拿到了一个 `datadome` cookie，`/js/` 也回了 200——这到底算不算「过了」？**

答案是：**不算，而且差得很远。** 这篇会用一组对照实测把「拿到 cookie = 成功」这件事证伪，顺便说清楚 DataDome 和前两家在「判据」上的根本区别。先把能证的和不能证的分开摆清楚，再讲链路、编码器、补环境各一遍。

老规矩，沿用前两篇的底线：**不写成复现教程。** 会话级字母表的真值、种子常量、cfgSeed、`ddjskey`、真实端点、profile 数值这些「抄了就能跑」的东西，全部留白或打码。

> 仅用于自有站点或明确授权的测试环境。本文以某奢侈品电商官网（DataDome 的公开客户、采用一方域名部署）为观察对象，只讲结构与方法，不提供任何可直接复用的实现、常数或端点。

---

## 1、先把「证明了什么」和「没证明什么」摆清楚

前两篇我习惯开头给一张「成功」表。这篇不行——因为这家的「成功」判据本身就是坑，所以先把证据分成两堆。

### 1.1 硬证据（离线可复现，一个请求都不花）

这些是实打实的，方法是在 happy-dom 里跑**原始** bundle，把时钟冻结到某个时刻，记录它真正喂给编码器的每一个 `(字段名, JSON 值)`，再用自己的原生 codec 重算，和 bundle 的输出做**整串比较**：

```text
$ 逐字节复验（冻结时钟，三个不同时刻各跑一次）
  run 0 pairs=186 jsplLen=5390 mineLen=5390 IDENTICAL
  run 1 pairs=184 jsplLen=5258 mineLen=5258 IDENTICAL
  run 2 pairs=184 jsplLen=5256 mineLen=5256 IDENTICAL
  *** CODEC MATCHES BUNDLE ***
```

三条链路的加密载荷都对齐过：

```text
  tags.js      /js/ jspl                    IDENTICAL
  captcha      ddCaptchaEncodedPayload      PURE MATCH 7367 == 7367
  interstitial payload(plv2)                PURE MATCH 6612 == 6612
```

这证明的是：**我们不是在「模仿」bundle，而是在等价重算**。加密这一层，纯算是扎实的。

### 1.2 一个坑：`/js/` 对谁都发 cookie

我原本打算用「`/js/` 返回 200 + cookie」当成功判据。做对照的时候顺手测了一下 `/js/` 到底校不校验 payload——结果直接把这个判据废掉了：

```text
# 往 /js/ 发不同的 jspl，看它给不给 cookie
  valid    -> status=200 cookieLen=128 cookie=datadome=MyRE9sVS…
  empty    -> status=200 cookieLen=128 cookie=datadome=k66wzBsa…
  garbage  -> status=200 cookieLen=128 cookie=datadome=98xtH26a…   ← 等长随机串
  half     -> status=200 cookieLen=128 cookie=datadome=P8DaMRr~…   ← 截掉一半
```

**空串、等长随机垃圾、截半的 jspl，`/js/` 一律回 200 + 一个 128 字符的 cookie。** 也就是说，`/js/` 这个上报端点对谁都发 cookie——cookie 里编码的是服务端给你算的**分数**，不是一张「你过了」的通行证。「拿到 cookie」这件事本身，信息量约等于零。

### 1.3 没证明的：纯算 cookie 能不能解封受保护页

这就引出这篇的核心实验（§7）。结论先行：**在我能拿到的所有出口上，没能证明纯算 cookie 单独有用**——不是它没用，是 DataDome 的放行根本不在逐请求地看这个 cookie，而是看出口 IP 和行为，所以「cookie 有效性」这个变量被 IP 信誉盖过去了，隔离不出来。

---

## 2、部署形态与三条链路

### 2.1 一方域名部署

这家客户没有用 DataDome 的默认域名，而是**把采集和上报都架在自己的子域下**（`dd.<主域>/tags.js` + `dd.<主域>/js/`，页面里 `window.ddoptions.endpoint` 显式指定）。站点 key（`window.ddjskey`，等同编码里的 `hsh`）跟着页面发。挑战域名仍是 DataDome 自己的那套 `*.captcha-delivery.com`。

### 2.2 三层与请求顺序

```text
GET 目标页
 ├── 200 + ddjskey/ddoptions   → 页面正常，加载 tags.js
 │     └── POST /js/  (jspl)        ← 200 + cookie（注意：对谁都发，见 §1.2）
 ├── 403 拦截页(~1KB)          → body 里一行 var dd={…}
 │     ├── rt='i' → interstitial(device check)  → POST /interstitial/
 │     │        ← {cookie, view:"redirect"|"captcha", url}
 │     └── rt='c' → captcha  → GET /captcha/check?…&ddCaptchaEncodedPayload=…
 │                           ← {cookie}
 └── t='bv'  → IP 被判死（换出口）
```

拦截页里那一行 `var dd={…}` 是整条挑战链的路由表：`rt` 决定走 device check 还是 captcha，`t` 是挑战类型，`cid/hsh/s/e/b` 是原样带进挑战 URL 的会话种子。

---

## 3、一个编码器，三条链路

这是 DataDome 工程上最「省」的地方，也是加密层能纯算的根基。

### 3.1 编码器结构

`tags.js` 把两百多个信号打包成一个叫 `jspl` 的字符串。拆开（去混淆后）看，它是一个**确定性加密器**，核心是四个小函数：

- 一个 **xorshift32** 作状态推进（JS 位运算强制 int32，实现里必须保持同样的截断）；
- 一个 **31-bit 字符串 hash**（命中 0 时返回一个常量兜底，否则种子为 0 会退化成全零流）；
- 一个 **带计数器的 keystream** `g(seed, counter)`：每个 xorshift 状态出 3 个字节，主流带一个递减计数器、收尾流不带——这个「创建时捕获的布尔」是最容易看漏的一处；
- 一个 **6-bit → 可见字符** 的映射，生成一张 64 字符的自定义表（URL-safe base64 的变体，不是标准表）。

打包过程：每个字段把 name/value 各自 `JSON.stringify`，逐字节 XOR 主 keystream，字段之间插入被异或过的 `{` / `,` / `:`；`finalize` 阶段追加一个包序号字段，对整串做**二次异或**，最后 3 字节一组过那张自定义表输出。种子推导里混了站点 key 的 hash、一个按站点固定的 `cfgSeed`、以及 `Date.now()` 的一个移位——所以载荷和时间强绑定。

> 具体的 xorshift 常数、hash 乘子、64 字符表的真值、各个盐、`cfgSeed` 和 `ddjskey` **全部留白**。

### 3.2 三条链路只差两个参数

真正漂亮的地方：**interstitial 和 captcha 的加密载荷用的是同一个编码器**，连常量都一样，差别只有两个——第二个工厂参数 `cfgSeed`，和自动注入的合成字段名：

| 链路 | 产出字段 | 和 tags.js 的差别 |
| --- | --- | --- |
| `tags.js` → `/js/` | `jspl` | —（基准） |
| `interstitial`（device check） | `payload`(plv2) | 只换 `cfgSeed` + 两个合成字段名 |
| `captcha`（无感验证码） | `ddCaptchaEncodedPayload` | 只换 `cfgSeed` + 两个合成字段名 |

一份 codec 把「字段名 / cfgSeed」参数化，就同时覆盖三条链路，三处都做了逐字节验证（§1.1）。

---

## 4、纯算：把 /js/ 的加密压到 2ms

「纯算」= 不执行任何浏览器 JS，用原生代码算出载荷。前提是 §1.1 已证明的「等价重算」。真正的难点不在加密，在**信号表**——两百多个环境观测值。可以分层处理：常量层（UA/屏幕/GPU/编解码/字体）取自一次机型 profile；会话层（时间戳/包序号）现算；连接层（Navigation Timing）由旁车暴露的字节数/耗时换算；交互层（鼠标计数）合成一段平滑递增。

单次生成约 2ms，对照沙箱跑官方 `tags.js` 约 2500ms——加密这一步快约 1200 倍。**但请记住 §1.2：算得再快、cookie 拿得再顺，都不等于能访问。**

---

## 5、补环境：给 DataDome 一个假 Chrome

和前两篇一样，补环境**不重写算法**：给官方 bundle 造一个足够像 Chrome 的壳（happy-dom），让它自己跑、自己编码、自己回帖，我们只拦它产出的请求。答案不是手搓的，是**从本机真 Chrome 录下来再原样回放**：navigator 一长串属性、UA-CH 高熵字段、WebGL vendor/renderer/参数表、19 项 `canPlayType`、12 项 `matchMedia`、权限状态、字体可测性、`speechSynthesis` 语音数、键盘布局……

对齐率实测（真实 Chrome 216 个信号为基准）：

| 阶段 | 对齐项 | 主要缺口 |
| --- | --- | --- |
| 只装 navigator | ~110 | WebGL 全空、媒体表全空、插件缺失 |
| + OffscreenCanvas / Worker | ~160 | 视频/音频编解码、matchMedia |
| + MediaSource + 媒体表 + matchMedia | ~190 | 少量 API 面、时间相关 |
| + API 桩 + speech + keyboard | ~195 | `nt_*`、交互计数、指纹哈希 |

两个最容易翻车的点：**属性要挂在原型上不是实例上**（bundle 用 `hasOwnProperty.call(navigator,'platform')` 区分真假）；**worker 指纹**要能从 `new Blob([...])` 文本重建 worker 并给出一致的 `OffscreenCanvas` WebGL 参数。补环境这条路，拿来采 profile 最合适。

---

## 6、内联 VM 与 plv3：DataDome 的 Proof of Browser

挑战链的请求里除了 §3 的 `payload`，还有一段 `plv3`，来自 bundle 里**内联的一个 VM**，也是 DataDome 公开讲过的 Proof of Browser 的载体。把那段长 base64 解出来能看到三类东西：一张 **handler 表**（106 段明文 JS 源码，每段形如 `const n=arguments[0];n[20](6);…`，`n` 是 VM 的寄存器/栈数组）、一个**内联 wasm**（约 22KB，`\0asm` 开头，密码学藏这里）、少量 CSS/图标。语义就在源码里，只是被打散成状态机。

理论上纯算 `plv3` 是三步：抽取 handler + wasm（已做）→ 建 `tag→handler` 表 → 实现 `n[]` 语义跑状态机。目前只做到第一步，**`plv3` 仍由沙箱执行 bundle 得到**。取舍：它只在挑战两条分支需要，而挑战本身就有 ~10s 固定开销，纯算它收益不大。

---

## 7、对照实测：cookie 到底算不算数

这是这篇的核心，也是被 §1.2 那个坑逼出来的。Akamai 那篇做过一组「合法 vs 伪造」的对照，结论是**服务端在逐字节强校验 sensor 内容**（改 30 个字符就恒 `-1`）。DataDome 这边我想问同一个问题，结果**恰好相反**。

### 7.1 设计

固定其余变量（同一受保护 URL、同一出口 IP），**只改 cookie 这一个变量**，看 DataDome 放不放行。判据：受保护页返回 `403` + body 里有 `var dd={` 表示被 DataDome 挡；返回 `200`（真实商品页）或 `404`（源站说没这个路径、但已经越过 DataDome）表示放行。三种 cookie：

- **none**：不带 `datadome`；
- **valid**：纯算算出、`/js/` 刚签发的有效 cookie；
- **forged**：把有效 cookie 末尾篡改掉的伪造值（或一段明显过短的垃圾串）。

### 7.2 家用 IP：焐热之后谁都放行

先在本机直连上跑五轮，每轮各发一次 none / forged / valid：

```text
  r0 none  ->200 PASS   r0 forged ->200 PASS   r0 valid ->200 PASS
  r1 none  ->200 PASS   r1 forged ->200 PASS   r1 valid ->200 PASS
  …（r2–r4 同）
  tally: none 5/5   forged 5/5   valid 5/5
```

一开始这个 URL 裸请求是 `403`，跑了几次之后**整条 IP 进了信任窗口，无 cookie / 伪造 / 有效全部 200**。换句话说，我之前看到的那次「`403` → 带 cookie `200`」根本不是 cookie 的功劳，是 IP 自己热起来了——**伪造 cookie 对照把这点戳穿了**。

### 7.3 住宅出口：放行按请求节奏交替，与 cookie 无关

换到住宅代理，挑一个此刻会严格挑战的出口，在**同一出口**上交错发有效/伪造 cookie（有效 cookie 先在该出口 `/js/` 现签，保证 IP 绑定）：

```text
exit 122.183.x  (同一受保护 URL，交错 8 次)
  V:403/dd  F:404  F:403/dd  V:404  F:403/dd  V:404  V:403/dd  F:404
  valid pass 2/4   forged pass 2/4   => 完全相同（cookie 无关）
exit 113.23.x   同样 2/4 : 2/4
exit 182.77.x   同样 2/4 : 2/4
```

放行与否严格按**请求位置交替**（奇数挑战、偶数放行），和 cookie 是真是假**毫无关系**——垃圾 cookie 和有效 cookie 各过 2/4。再加上 §1.2「`/js/` 对谁都发 cookie」，证据链就闭合了。

### 7.4 跨 10 个出口的全貌

| 出口状态 | none | forged | valid | 解读 |
| --- | --- | --- | --- | --- |
| 「太信任」出口（约 3/10） | 200 | 200 | 200 | 谁来都放，cookie 无意义 |
| 「挑战」出口（约 5/10） | 403 | 403/404 交替 | 403/404 交替 | 按节奏放行，与 cookie 无关 |
| 「封死」出口（约 2/10） | 403 | 403 | 403 | 谁来都挡，cookie 无意义 |

三类出口没有一类是「看 cookie 真假决定」的。

### 7.5 结论

> **DataDome 的 `datadome` cookie 是一个「分数载体」，不是 Akamai `_abck=0` 那种二元通行证。** 边缘每次请求都用「cookie 分数 + 出口 IP 信誉 + 行为/时序」综合判，而在信誉差的出口上，IP 这一项直接盖过 cookie。所以「纯算出一个服务端接受的 cookie」是**必要但远不充分**的：加密对了只是拿到了入场资格，真正决定放不放行的是出口。

这也解释了为什么 DataDome 的实战文章里，「用什么 IP」永远比「cookie 怎么算」占的篇幅大。

---

## 8、版本换壳实测：5.11.5 → 5.12.0

写这篇时拉线上 bundle，正好赶上 `tags.js` 从 **5.11.5（145,682B）升到 5.12.0（149,075B）**。抽取器立刻报结构变化：`anchor g1 missing — codec shape changed`。定位下来，改的全是**名字和形状**：

| 位置 | 5.11.5 | 5.12.0 |
| --- | --- | --- |
| 编码器入口 | `return g1=function(n,t){` | `return C1=function(t,n){`（**改名 + 两参数互换**） |
| keystream 函数 | `s()` | `f()`（改名） |
| 时间盐表达式 | `Date.now()>>3^<n>` | 不变 |

常量、字母表、种子推导**没动**。证明方法：把 5.11.5 冻结下来的常量（spec 文件）原样拿去对 **5.12.0** 的 bundle 做整串比较，只把验证器的两个源码锚点重定位到 `C1` / `f()`、并处理参数互换——

```text
$ 对 5.12.0 复验（常量仍取自 5.11.5 的冻结 spec）
  run 0 pairs=186 jsplLen=5390 mineLen=5390 IDENTICAL
  run 1 pairs=184 jsplLen=5258 mineLen=5258 IDENTICAL
  run 2 pairs=184 jsplLen=5256 mineLen=5256 IDENTICAL
  *** CODEC MATCHES BUNDLE ***
```

**换版换的是壳，不是算法。** 需要人动手的只是把抽取器/验证器的几个锚点从 `g1` 挪到 `C1`，codec 一行没改。这和 Akamai 那篇「codec 跨 26 个 build 签名没变过」是同一个结论——加密核心很稳，轮换的是外壳。内联 VM 这次也没动（`handlers=106 / wasm=22081B / wasmChanged=false`）。

---

## 9、传输层：TLS + HTTP/2 指纹

DataDome 在拿到 HTTP 之前先看 TLS ClientHello 和 h2 参数，`curl`/`undici`/OpenSSL 直接判掉。所有请求走一个 Go 旁车（utls 指定 ClientHello，fhttp 指定 h2 SETTINGS/窗口/伪头顺序），复刻的是 Chrome 的**行为**而不是某个固定哈希——Chrome 110+ 每次连接都打乱扩展顺序并随机 GREASE。

这次实测还踩到一个代理层的坑，值得记：**住宅代理要用 https 代理端点（CONNECT over TLS）**。同一套凭据，`curl -x http://gate:port` 的明文 CONNECT 被网关直接中止（`Proxy CONNECT aborted`），而旁车走 `https://user:pass@gate:port`（且密码里的 `=` 要 percent-encode 成 `%3D`）就正常建隧道。另外 cookie 归属旁车进程的 jar，挑战页/上报/业务页必须走同一个出口端口（IP 绑定）。

---

## 10、三家横向对比

把这个月拆的三家摆一起，差别主要在**判据**：

| 维度 | Cloudflare | Akamai | DataDome |
| --- | --- | --- | --- |
| 判据 | token / `cf_clearance` | `_abck` 第二段一个字符 | **没有干净的二元判据**（cookie 是分数） |
| 服务端校验载荷内容？ | 是 | **是（逐字节，改 30 字符即 -1）** | **否（/js/ 对空/垃圾也发 cookie）** |
| 加密核心 | 寄存器 VM + 会话级 RSA 信封 | 会话级字母表 + LCG + 内容签名 | xorshift keystream + 二次异或 + 自定义表 |
| 通道数 | Turnstile / 5s 盾 | SBSD / `_abck` | tags.js / interstitial / captcha（**一个编码器**） |
| 另有内联 VM | 是 | 否 | 是（plv3，106 handler + wasm） |
| 真正的天花板 | 同出口行为判断 | 出口 IP 信誉（业务边缘层） | **出口 IP 信誉（而且盖过 cookie）** |

一个有意思的对照：**Akamai 对 sensor 做逐字节强校验，所以「算对内容」能直接换来 `_abck=0`；DataDome 的 `/js/` 对内容几乎不校验，cookie 只是分数，所以「算对内容」换不来确定性的放行。** 两种极端，逆向时要用完全不同的判据去验收——在 DataDome 上用「cookie 到手」当成功信号，会把自己骗得很惨。

---

## 11、总结

这篇和前两篇不太一样，是被一个「负结果」撑起来的。

能确定的（硬证据）：

1. **加密层纯算是扎实的**——一个编码器打通 tags.js / interstitial / captcha 三条链路，逐字节与官方 bundle 一致；
2. **版本换壳 ≠ 换算法**——5.11.5→5.12.0 重命名 + 参数互换 + keystream 换名，冻结常量对新 bundle 仍逐字节一致，只需挪几个锚点。

必须说清楚的（没能证明的）：

3. **「拿到 datadome cookie」不是成功判据**——`/js/` 对空/垃圾/截半 payload 一律回 200 + cookie；
4. **纯算 cookie 在我能拿到的出口上无法被证明单独有用**——交错对照里有效与伪造的放行率完全相同，放行按出口 IP 信誉 + 请求节奏，DataDome 不做逐请求 cookie 校验。它是分数载体，不是通行证。

所以如果有人问「DataDome 纯算了吗」，诚实的回答是：**加密层纯算了、而且能扛版本换壳；但「纯算 = 能稳定访问」这一步，卡在出口 IP 上，没有一个我手上的出口能把 cookie 的作用单独验出来。** 要继续往下走，重点不在再抠哪个加密函数，而在出口质量（原生住宅/移动）和把 `plv3` 从沙箱搬进纯算——这两件才是现在的瓶颈。

老规矩，本文只讲结构和思路，**会话级字母表、xorshift/LCG 常数、种子推导、cfgSeed、`ddjskey`、真实端点、profile 数值全部留白或打码**。写出来就会过期，对双方都没好处。

---

**免责声明**：本文内容仅供安全研究与技术学习交流，请勿用于任何非法用途。因使用本文信息导致的后果由使用者自行承担。

| © White's Blog | [haloowhite.com](https://haloowhite.com) | [Telegram @haloowhite](https://t.me/haloowhite) |
