# Linux QQ 3.2.19-39038 纯算签名 backend 说明

本文记录 `qsign/internal/linuxqq319` 的实现性质、阶段拆解、验证方式和与既有模拟器路径的边界。

## 一、实现性质：纯 Go 代码重写，不是 VM 解释器，也不是 unidbg 路径

结论：这是**纯算（纯 Go 重新实现）**，三条判据如下。

1. 运行时不加载任何 `.so`、ELF、字节码或寄存器上下文。
   `linuxqq319` 的 import 只有标准库和 `qsign/internal/sign`：
   `bytes`、`context`、`crypto/md5`、`encoding/binary`、`encoding/hex`、
   `errors`、`fmt`、`hash/crc32`、`math/bits`、`strings`、`time`。
   没有 `unicorn`、`dynarmic`、`gonidbg`、`unidbg`、`dlopen`、`mmap` 之类的符号。
2. 每个 native 阶段都被翻译成普通 Go 函数，密码学原语是手写的
   （ChaCha20 block、RC4 KSA/PRGA、glibc TYPE_3 `rand()`、表驱动分组变换），
   不存在"读指令 → 解释执行 → 回写寄存器"的循环。
3. 与 native 的等价性靠固定样本交叉验证，而不是靠运行时仿真：
   `testdata/native_fixtures.json` 保存了 48 组 native 采集结果
   （`vm2_hex`、`vm3_hex`、`selector6_hex`、`parent_source_hex`、
   `selector7_hex`、`vm35_input_hex`、`native_extra_hex`、`native_sign_hex`），
   单测逐阶段比对；纯算实现只要任一常量/字节序/位宽写错就会在该样本上失败。

文件名里的 `vm3.go` / `vm35.go` 指的是 native 侧被虚拟化保护的三段算法编号，
不是"我们写了一个虚拟机"。真正被还原的是这三段算法本身：

| 名称 | native 形态 | 纯算形态 |
| --- | --- | --- |
| VM2 | 虚拟化保护的 RNG 映射 | `deriveVM2` + `glibcRand`（TYPE_3，先丢 310 个输出） |
| VM3 | 虚拟化保护的流加密 | RC4 KSA/PRGA 派生 8 字节 → ChaCha20 block（20 轮，nonce 固定） |
| VM35 | 虚拟化保护的分组变换（AES 风格） | `expandKey` / `transformState` / `serializeBlock`，表常量硬编码 |

## 二、与既有 Android 路径的边界

- `signbackend.BuildLinuxQQSigners` 只接受 `backend == "linux_qq_3_2_19"`，
  且 `version` 必须精确等于 `linuxqq319.Version`，否则直接报错；
  这样可以防止把纯算 profile 悄悄套到别的版本上。
- `ConfiguredSessionFetcher` 先查纯算 signer 表，未命中才回落到
  `session.Manager`（Android FEKit + unicorn/dynarmic 那条路径）。
- Linux profile 是 **sign-only**：`Energy`、`GetEst`、`GetXwDebugID`、
  `ByteData`、`CmdWhiteList` 统一返回 `errLinuxQQSignOnly`；
  `index_handlers.go` 里对带 `backend` 的协议在 `/register`、`/init`、
  `/energy` 等入口直接返回 `configured backend supports only /sign`。
- `init_field3_hex` 只用于 signer 初始化，`/index` 响应中会被清空，避免泄漏。

## 三、签名链路（`Signer.DeriveAt`）

1. `clockMicroseconds`：`system_clock` → 微秒，取秒内余数；对 int64 两端溢出做了显式拦截。
2. `deriveVM2`：秒内微秒低 32 位按大端当 srand seed，走 glibc TYPE_3，映射到捕获字母表得到 4 字节。
3. `serializeInitField3`：`init_field3` 走 varint 前缀的 `0x12` 段，长度上限 252 / 输出上限 255。
4. `deriveVM3`：`MD5(extra || buffer)` 前 16 字节 + 微秒大端 4 字节，与 ChaCha20 流和 `0x81` 异或。
5. `selector6`：`vm2[4] || microseconds(BE) || MD5(vm3)[0:8]`，CRC32 放进 `parentSource` 头两字节。
6. `selector7`：插入 marker（`0x80` 基础位，命令含 `login` 置 `0x02`，非 wrapper 调用置 `0x08`）。
7. `transformVM35`：20 字节输入补 12 个零，两轮 16 字节 CBC 式链式块，取末态 34/35/32/33 号 word 输出 32 字节 sign。

## 四、验证

算法层不依赖 cgo，直接跑：

```bash
cd /Users/doumsg/dev/project/qsign-scalpel-go/qsign
go test ./internal/linuxqq319/ ./internal/config/
```

`signbackend` 适配层和 `qsign-server` 端到端用例走引擎 tag（macOS arm64 需要
`AGENTS.md` 里的 cgo 环境变量）：

```bash
go test -C ./qsign -tags "unicorn" ./internal/libserver/ ./pkg/qsignserver/ ./internal/signbackend/
```

`linuxqq319` 包本身是纯 Go，不依赖 cgo；引擎 tag 只影响会话层与 server 的测试链接。

## 五、本分支的剥离范围

本分支（`dev_chunsuan_linuxqq`）只带纯算本体和最小接入，不含 API 行为变更：

- 包含：`internal/linuxqq319`、`internal/signbackend`、`config.Protocol` 的
  `backend` / `init_field3_hex` 字段与 `BackendLinuxQQ319` 常量、`config.json`
  的 profile 注册、`internal/libserver` 与 `pkg/qsignserver` 的 fetcher 替换、
  端到端用例。
- 不含：`/index` 脱敏 `init_field3_hex`、sign-only backend 在 `/register`、
  `/init` 等入口的 400 拒绝。这两项属于 API 行为变更，留在接入分支另行评审。
  在只带纯算分支时，对 Linux profile 调用 `/register`、`/init` 会落到
  `session.Manager` 并返回版本不支持，与接入分支的显式 400 语义不同。

## 六、代码导读

| 文件 | 作用 |
| --- | --- |
| `profile.go` | 版本绑定常量、VM2 字母表、VM35 的 256 字节替代表与 36 个轮常量，以及常量表解析入口 |
| `time_rng.go` | `system_clock → 秒内微秒` 换算、glibc TYPE_3 `rand()`、VM2（第一段） |
| `vm3.go` | VM3（第二段）：RC4 派生 key 前缀 + 手写 ChaCha20 block |
| `vm35.go` | VM35（第三段）：密钥扩展、主变换、输出重排、两块链式分组 |
| `signer.go` | 链路编排：8 个阶段按顺序串起来，并在每个阶段校验长度与边界 |
| `signer_test.go` + `testdata/native_fixtures.json` | 48 组 native 样本逐阶段回归 |

阅读顺序建议：先看 `signer.go` 的 `DeriveAt`（能看清整条链路的阶段划分），
再按 `time_rng.go` → `vm3.go` → `vm35.go` 逐个看算法实现，
最后用 `profile.go` 的常量核对字节序与表内容。
