# 第111轮 三项收尾勘察结论（实现前）

本文件记录开工前的代码事实核查，作为实现依据。**不是验收记录**。

## T1 CPU / 资源计数（D02 / D11）

### 现状
- `sysClockGettime`（`gonidbg/internal/kernel/syscall_filesystem.go:401`）对
  `CLOCK_PROCESS_CPUTIME_ID`(2) / `CLOCK_THREAD_CPUTIME_ID`(3) 走 `case 2, 3` 的
  **显式零计数模型**：sec/nsec 保持 0，注释明确“host elapsed time must never
  stand in for guest CPU time”。这是刻意的正确性约束，不是遗漏。
- `times()`、`getrusage()` 同样为零计数。

### 引擎侧可用工作量来源（已逐一核实）
| 引擎 | 可用计数 | 结论 |
|---|---|---|
| dynarmic | `Callbacks::ticks_total`（`dyn_shim.cpp:284`），经 `GetCNTPCT()` 暴露 | **当前不可用**：`make_jit` 设 `enable_cycle_counting = false`（`dyn_shim.cpp:468`），vendored 头 `interface/A64/config.h:285` 明确 “AddTicks and GetTicksRemaining are never called, and no cycle counting is done”。故 `AddTicks` 不触发、`ticks_total` 恒为 0。
| unicorn | vendored 为 Unicorn 2（`UC_API_MAJOR 2`），有 `uc_ctl` | **无 icount 控制项**：`uc_control_type` 枚举（`unicorn.h:552`）只有 MODE/PAGE_SIZE/ARCH/TIMEOUT/USE_EXITS/EXITS_CNT/EXITS/CONTEXT_CPU/CONTEXT_MEMORY，无指令计数。`uc_emu_start` 的 `count` 参数是**上限**而非已执行计数，只能借“剩余”反推。
| hypervisor | 真实 CPU 执行 | `CNTPCT_EL0/CNTVCT_EL0` 的 `MRS` 在本 OS **原生读取不被捕获**（`hv_shim.c:769` 注释），现有 `handle_sysreg` 只处理“被捕获时”的情形并返回 0。无 PMCCNTR 使用者计数。

### 关键约束
`enable_cycle_counting = false` 不是随意设置：`dyn_shim.cpp:466` 注释说明，单次
getSign 一旦按 dispatcher 返回逐块扣减，会**跑爆 2^32 指令预算**，因此关掉周期计数，
把预算降级为纯粹的失控保护。调度器抢占走的是 **syscall/interrupt 预算**
（`scheduler.go`、`emulator.go:150`），不是周期计数。

即：**开启 dynarmic 周期计数会与既有预算机制冲突**，需要同时重新设计预算来源，
风险波及三个后端与签名路径。

## T2 真实共享映射（D04 / D16）

- 拒绝点唯一：`gonidbg/internal/kernel/context_helpers.go:253`，`flags&0x0f != mapPrivate`
  直接 `-EINVAL`。
- 历史调查结论（backlog 第108轮）已确认：需要新增真实 backing / alias API 与后端
  ownership，**不能用复制替代 alias**。
- 工作量集中在 `memory.Space` 与三个后端（unicorn / dynarmic / hypervisor）的
  映射语义；属最大单项。

## T3 ART 与静态检查动态覆盖（D15）

### 已确证的事实（本轮静态核实，可复现）

1. **`3AF988` 构造的两个搜索串已成功还原**（XOR 混淆，`data[0]`=flag、`data[1]`=key）：
   - 第一串（`0x7D786A6E64620601` / `WORD4=29734` / `BYTE10=105`）→ **`libart.so`**
   - 第二串（`0x757B7A6C7A5B0601` / `DWORD2=1752655680` / `WORD6=25198`）→ **`PrettyMethod`**
   - 这**证实了** d15 文档第 17 行的判断（“构造 `libart.so` / `PrettyMethod` 搜索字符串”），
     且可独立复算，不再是猜测。

2. **`PrettyMethod` 不是 libfekit 的导入或导出**。`.dynsym` 共 2277 项，无 `PrettyMethod`、
   无 `libart` 相关符号。与 d15 文档第 21 行一致（只有 `dl_iterate_phdr` 导入）。

3. **`0x3AFCE0` 是被 qvmp VM 虚拟化的函数**，这是本轮最重要的新发现：
   - 该地址落在 `_arm64_qvmp_interpreter_float`（`0x3a9850`，size `0xc0`）之后
     **+0x6490** 处，即属于 qvmp 虚拟化代码区，而非普通编译代码。
   - 从 `0x3afce0` 到 `0x3b3000` 之间有 **3272 条指令**，控制流被完全扁平化：
     形如 `mov w0,#imm16 / movk w0,#imm16,lsl#16 / cmp w3,w0 / b.eq ...` 的
     **层层嵌套二分派发**，配合 `BR X8` 间接跳转。
   - 这正是 d15 文档第 19 行所说“在间接 `BR X8` 处缺失可用控制流”的真实原因：
     **它不是编译器生成的普通函数，而是 qvmp 字节码解释器的 handler 派发树。**

4. **该二进制不是 VMProtect**（已按启发式排除）：无 `.vmp0/.vmp1` 节名、
   无 RWX 段、无 `VMProtect` 字符串、`.text` 为正常 `AX`。
   实际保护是腾讯自研 **`qvmp`**：
   - 导出符号：`_arm64_qvmp_interpreter_default`(0x3a93ac)、`_arm64_qvmp_interpreter_int32`(0x3a96d0)、
     `_arm64_qvmp_interpreter_double`(0x3a9790)、`_arm64_qvmp_interpreter_float`(0x3a9850)，各 `0xc0` 字节。
   - 同区还有 `crc32_*`、`inflate/inflateEnd/inflateInit2_`（**静态链接进本二进制**，非导入：
     `nm -D --defined-only` 可见 `crc32`@`0x3b7568`、`inflate`@`0x3b7e64`）——典型的“压缩 + 校验 + 虚拟化”组合。
   - 另按 VMProtect 检测方法论逐项打分（节名/导入稀少/dlsym 批量解析/字符串贫乏/RWX 段均不命中），
     确认**不是 VMProtect**，与自研 qvmp 相符。详见 `d15-art-implementation-notes.md`。

### 结论与边界

- `libart.so` / `PrettyMethod` 的**扫描意图**现在有确证；但**回调函数体（`0x3AFCE0`）的语义
  必须经 qvmp 去虚拟化才能还原**，静态阅读二进制无法直接得出符号匹配与返回 ABI。
- 因此 d15 文档第 19 行的禁止项依然有效且**更加明确**：
  **禁止据 `PrettyMethod` 子串猜一个符号并绑定总成功函数。**
- 去虚拟化 qvmp 是**独立的大型工程**（需要 handler 表提取、字节码抽取、语义映射），
  不应与 D01–D16 收尾混在一起当作小改动交付。

### 实现顺序建议

按“风险 × 可见收益”排序：

1. **T2 MAP_SHARED**：有明确正确性判据（同物理页共享、写回文件），可写强断言测试，
   不依赖任何逆向成果，收益确定。
2. **T1 CPU 计数**：按已确认语义（guest 指令数换算）实现，需触碰引擎预算机制，回归面大。
3. **T3 ART 动态覆盖**：**前置依赖 qvmp 去虚拟化**。在完成去虚拟化前，
   任何“打通 ART 分支”的实现都会退化为伪造模块或猜测符号，**违背 backlog 的禁止项**，
   因此不建议在缺少该前置成果时强行实现。

> 说明：本节的判定仅依据静态核实（ELF 解析、dynsym 遍历、反汇编、字符串反混淆），
> **没有**运行 9.3.70 的 ART 分支，也**没有**证明任何检测结果。

---

## T2 共享映射可行性实测（第111轮）

拒绝点：`gonidbg/internal/kernel/context_helpers.go:253`，`flags&0x0f != mapPrivate` → `-EINVAL`。

### 后端别名能力（逐一核实）

| 后端 | 机制 | 可行的真共享方案 |
|---|---|---|
| unicorn | `uc_mem_map_ptr(uc, guestVA, size, prot, HOSTPTR)` 把 guest 区间挂在**调用方拥有的宿主缓冲**上 | **已实测可行**，见下 |
| dynarmic | `Mem::ptbl[va>>12]` 每 guest 页一个自有 buffer；`unmap` 无条件 `std::free(ptbl[pg])` | 需改 ownership/引用计数，否则两个 VA 共享一 buffer 会 **double free** |
| hypervisor | 全局 `g_pages[]` 按 **IPA** 索引，`hv_vm_map(host, physical, ...)`；注释明确 “one VM means one IPA -> host page” | 两个 guest VA 必须经 stage-1 指向**同一 physical**，需改 stage-1 建表 |

### unicorn 别名行为实测结论（可复现）

用 `third_party/vendor/unicorn/lib/libunicorn.a`（Unicorn 2，`nm` 确认导出 `_uc_mem_map_ptr`）
写独立 C 探针，把两个不同 guest VA（`0x10000000` / `0x20000000`）映射到**同一个宿主缓冲**：

- 经 VA `A` 写入 `"SHARED!"` → 读 VA `B` 得到 `"SHARED!"`，宿主缓冲也是 `"SHARED!"` → `ALIASING_WORKS=1`
- `uc_mem_unmap(A)` 之后，经 `B` 仍能读到 `"SHARED!"` → `SURVIVES_UNMAP=1`

结论：**unicorn 上可以做真实共享映射**，写穿立即可见、单侧 unmap 不破坏另一侧。
这不是"映射时复制"，满足 backlog 对 shared/writeback 的真实语义要求。

### 边界

- 宿主缓冲的**所有权与释放时机**必须由 gnidbg 侧记账管理（谁最后 unmap 谁释放），
  不能沿用"每页自有、unmap 即 free"的现有假设。
- `uc_mem_map_ptr` 要求宿主内存至少 `PROT_READ|PROT_WRITE` 且不小于映射长度。
- dynarmic 与 hypervisor 需要各自的后端改造，属本项主要工作量。
- 文件写回（msync/回写）是独立于别名的第二件事：别名的共享 buffer 还需在 unmap/msync
  时写回文件对象，否则"共享"只在 guest 内可见而落不到文件。

### T2 实现进度：emu 层别名能力（unicorn + dynarmic 已完成）

新增 `emu.AliasBackend` / `emu.SharedBuffer` 抽象（`gonidbg/internal/emu/backend.go`）：
调用方（kernel 文件映射层）拥有共享字节，后端只把 guest 区间指过去。
**不能别名的后端不实现该接口**，调用方用类型断言检测并如实报不支持，
而不是退化成"映射时复制"再声称支持 shared。

| 后端 | 实现 | 状态 |
|---|---|---|
| unicorn | `uc_mem_map_ptr` 把 guest 区间挂到调用方宿主缓冲；`ucs_mem_map_ptr`/`ucs_has_mem_map_ptr` 走运行时符号解析（缺失则如实报错） | **完成并实测** |
| dynarmic | `Mem::alias()` 把 `ptbl[va>>12]` 指向调用方页；`shared_pages` 引用计数保证最后一个 unmap 才释放；`ptbl` 析构跳过调用方拥有的页 | **完成并实测** |
| hypervisor | 需改 stage-1 让两个 guest VA 指向同一 physical | 未开始 |

测试（`unicorn_shared_alias_native_test.go`、`dynarmic_shared_alias_native_test.go`、
`shared_alias_ownership_native_test.go` + 三个 build-tag 选择器）：

- **可见性**：经 VA A 写入 → VA B 读到；宿主缓冲也读到；反向从缓冲写 → 两个 VA 都读到。
- **隔离性**：两个不同 SharedBuffer 不得互相可见。
- **偏移**：`bufOff` 映射的是指定窗口，写入不得落到缓冲起点。
- **所有权**：unmap 掉多个映射中的一个后，churn 分配器 64 次，存活映射仍读到原值。

**负向对照（已实测，证明测试非空）**：
- 把 `MemMapAlias` 换成"私有映射 + 复制"（即 backlog 禁止的做法）→
  可见性与偏移测试**失败**（`B observed 全 0, want "SHARED-VIA-ALIAS"`）。
- 把 dynarmic unmap 改回无条件 `free` → 所有权测试**失败**
  （`surviving mapping reads 全 0, want "SURVIVING-SHARED-PAGE"`），
  且 ASan 在可见性测试上报 `heap-use-after-free`。
  注：**普通读取无法发现该 bug**（释放的内存往往仍持有正确字节），
  必须靠分配器 churn 才能确定性地暴露，这也是专门写所有权测试的原因。

四种构建组合（unicorn 单、dynarmic 单、双 tags 的两个引擎路径）全部通过；
`./internal/...` 双 tags 全绿。

**尚未完成**：hypervisor 别名；kernel 层放行 `MAP_SHARED`；
共享页写回文件（msync/unmap 回写）。当前 `context_helpers.go:253` 仍拒绝非 `MAP_PRIVATE`。

### T2 emu 层完成：三个后端全部支持真共享别名

| 后端 | 机制 | 状态 |
|---|---|---|
| unicorn | `uc_mem_map_ptr` 把 guest 区间挂到调用方宿主缓冲；`ucs_has_mem_map_ptr` 探测符号，缺失则如实报错 | **完成** |
| dynarmic | `Mem::alias()` 让 `ptbl[va>>12]` 指向调用方页；`shared_pages` 引用计数，最后一个 unmap 才释放 | **完成** |
| hypervisor | `hv_shared_alloc` 在 stage-2 注册共享区并返回 hpa；`hv_mem_alias_bytes` 让 guest 区间的 stage-1 PTE 指向该 physical | **完成** |

统一接口（`gonidbg/internal/emu/backend.go`）：
- `SharedBuffer`（`Cap`/`Read`/`Write`）—— 调用方拥有共享字节
- `AliasBackend.MemMapAlias(addr, buf, bufOff, size, prot)`
- `SharedBufferAllocator.NewSharedBuffer(size)` + 包级 `NewSharedBuffer(b, size)`

**为什么用"调用方缓冲"而不是"从已有映射取宿主指针"**：unicorn 的
`uc_mem_regions` 只返回 begin/end/perms，**没有任何取回宿主地址的 API**
（`nm` 确认无 getter），所以共享字节必须由调用方提供，不能让后端去"发现"。

测试（引擎参数化，一套断言跑三个后端）：
- `shared_alias_semantics_native_test.go`：可见性 / 隔离性 / 偏移
- `shared_alias_ownership_native_test.go`：unmap 一侧后 churn 分配器，存活映射仍读到原值
- `alias_test_*.go`：按 build tag 选择引擎；`GONIDBG_ENGINE` 指定，
  指定未编译的引擎**直接报错而不是静默回退**（回退会让测试谎称覆盖了某后端）
- hypervisor 需要 16 KiB 粒度，`aliasTestGranularity()` 按引擎给出

三个后端全部通过；`./internal/...`（unicorn+dynarmic）无回归。

**顺带修掉一个真实缺陷（非本轮引入）**：
`hv_vm_destroy()` 时只重置 `next_physical`，**没有清理进程级的 `g_pages`/`g_npages`**。
于是下一个 VM 从 `0xc00000000` 重新分配时，`host_for_shared()` 会命中上一个 VM
遗留的同物理地址条目，返回**已失效的宿主指针**——表现为后续共享映射读到全 0，
而单独运行时完全正常（典型的顺序依赖）。
修法：最后一个 engine 关闭、`hv_vm_destroy()` 时一并 munmap 残余 `g_pages` 并清零 `g_npages`。
另新增 `hv_engine.shared[]` 记录本 engine 分配的共享区，关闭时释放，
避免共享区在 engine 销毁后仍留在 VM 里。

**注**：这类顺序依赖 bug 单测单跑发现不了，必须让多个 engine 依次创建/销毁才能暴露。
