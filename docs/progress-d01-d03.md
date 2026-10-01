# D01/D03 验收进度

本轮按用户授权只新增独立测试和本文件；没有修改现有源码，也没有修改主进度文档或执行 native build。

## D01：times / setsockopt 编号核对

- ARM64 编号核对通过：`times=153`、`setsockopt=208`。
- `Names` 注册核对通过：153 对应 `times`，208 对应 `setsockopt`。
- `table` 注册核对通过；`times` 在固定一秒 epoch 下返回 100 tick（USER_HZ=100）。
- `times` 写回 32 字节 `tms`，尾部哨兵保持不变；空指针成功路径通过。
- 映射账本允许但 backend 写失败时返回 `-EFAULT` 的测试通过。
- `setsockopt(208)` 当前是既有成功 stub；本轮只核对编号、名称和注册，未扩大其语义实现。相关 socket 选项功能仍属后续范围。

## D03：mincore 现有验收核对

- 已有实现和测试覆盖页对齐、长度向上取页、地址/长度溢出、输入映射空洞、vec 未映射或只读、跨页/跨输出块失败不写回。
- 新增验收覆盖 `PROT_NONE` 映射按当前“映射即驻留”模型返回成功，并按页写回 vec。
- 新增验收覆盖解除映射后返回 `-ENOMEM`。
- 当前模型不声称模拟 Linux 真实按需分页或宿主物理页回收。

## 新增文件

- `gonidbg/internal/kernel/d01_d03_acceptance_test.go`
- `docs/progress-d01-d03.md`

## 测试结果

- 通过：`go test ./internal/kernel -run 'Test(D01|D03|Times|Mincore|ClockResourceOutputPermissions|BrkTracksMapping)' -count=1`
- 初始 `go test ./internal/kernel` 曾通过；随后工作区其他并行变更引入的 pipe 测试失败：`TestReadPipeAvailableDistinguishesEmptyOpenPipeFromEOF` 返回 `-9` 而不是 `-11`，与 D01/D03 无关。
- `go test ./...`（gonidbg）受并行变更阻塞：`gonidbg/emulator/hostfns.go:125` 缺少 return。
- `go test ./...`（qsign）受并行变更阻塞：`qsign/internal/profile/TestAndroidProperties` 的设备型号预期不一致，同时同一 hostfns 编译错误传播到依赖包。
- 未执行 native build、双引擎构建或 native runtime 验收。

## 归属建议

现有兼容性 backlog 已记录 D01/D03 的实现与历史三后端验收；本轮仅阅读 native 测试入口，没有重新执行，不能将历史记录计入本轮实测。明确发现 syscall inventory 第 51 行仍把 153 写成 setsockopt，检测面参考文档第 52/90 行仍描述旧实现。建议由对应文档维护者更新：153 为 times，208 已注册但仍为成功 stub。本轮不改这些文件。

本轮未发现 D01/D03 在已声明模拟模型内需要修改源码的新缺口；真实 CPU/child accounting、setsockopt 实际选项语义和真实物理驻留模型仍未实现。
