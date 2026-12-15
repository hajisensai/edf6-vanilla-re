# xgs 作业池调度与 Havok worker 数（build steam-17055427）

EDF.dll，地址都是 RVA。静态分析，没有断点；来源是 edf6-all-forces 的 `docs/scene-pool-re.md`。

## 原版协议

- 池对象（0x00065B90 构造，types/XgsPool.tsv）：+8 worker 表（每项 16 字节，worker 在 +8）、+0x18 worker 数、+0x20 作业数组、+0x28 作业数、+0x2C 原子游标、+0x30 作业函数。
- worker（0x00065F80，types/XgsPoolWorker.tsv）：+0x28 启动事件（自动复位）、+0x30 完成事件（手动复位）、+0x38 运行中、+0x40 线程初始化回调。线程由 CreateThread(CREATE_SUSPENDED) 建，入口 0x0003E630，用 0x0003E700 命名。
- 派发 0x00065E90：写 +0x30 / +0x20 / +0x28，游标清零，对每个 worker 做一次 ResetEvent(完成) + SetEvent(启动)。汇合 0x00065F10：对每个 worker 做一次 WaitForSingleObject(完成, INFINITE)，再清作业槽。worker 循环 0x000662E0 每次 lock xadd 领一个下标跑 fn(数组, 下标, 1)。调用线程只等，不干活。
- 所以 15 个 worker 的池上，一个作业也要约 30 次内核调用加 15 次等待。
- 全部游戏运行期派发 / 汇合共 17 对（原笔记 §2 的 refs 已穷举）：System 池 15 对（作业函数 0x0118FC00，128 字节记录，逐项调 vtable 槽 1）、动画池 1 对（0x0116F67E，作业函数 0x0116F610，16 字节记录）、加载线程上 FieldRender 初始化的临时池 1 对（0x0010EBF3，作业函数 0x00110F00）。两个区间循环都按区间逐项调用。
- 池的创建位置：System 池 0x01191845（worker 数 = 逻辑核数 − 1）、动画池 0x0116F547（GetSystemInfo 处理器数 − 1）、临时池 0x0010EBD6。三者初始化回调都是 0。作业记录由对象经 0x0013C410 压进 System+0x358。

## Havok worker 数

- 0x0118F1A9：线程数 = hkHardwareInfo（单例 0x020B8470）+0x18（物理核数）− 1，交给 0x0130F380（调用点 0x0118F1E7）。8 核 16 线程上是 7，worker 加游戏线程正好占满物理核；原版本来就按物理核配置，不是「没用满核」。
- 碰撞 / 求解图的构建（0x00E7E570、0x00E82390）只读 hkHardwareInfo+0x20 的 SIMD 特性位；parallel-for 0x009EB0B0 的块大小 = max(1, n / (2 × 物理核数))。任务图的形状与 worker 数无关，worker 数只改变谁在何时执行。
- 每线程静态表 0x020BEA00（步长 0x180）和 0x020C43C0（步长 0xFF0）按线程序号取（0x00983010 写 TLS 槽 0x0213AC78；游戏线程 0，worker 1..N），容量各 32 项（按到下一个被引用地址的距离推测），所以 N ≤ 31。
- 改线程数用原版 setNumThreads 0x0130FF70（线程池 vtable 槽 10）：队列 close → 等所有 worker 退出 process → 增（0x0130F850）/ 删 → 队列 reopen → processTaskQueue。

## 碰撞图里「游戏线程等」是什么

- 0x00A0F4F0 是默认任务队列的取任务循环：一个临界区保护一个优先级堆；完成任务后递减后继的依赖计数，就绪的入堆并放行空闲线程信号量（+0x150）；没有就绪任务就置等待位、离开临界区、等自己的信号量（0x009EAE60）。
- 已有实测（25 张图）：PostCollide 都是最后完成、都在 worker 上跑，其回调占游戏线程等待的 88%。所以这段等待是单实例 PostCollide（0x00DAC840 → 接触事件派发 0x00E781D0，监听器 Cling 0x006DAC10、Walk 0x011B94F0）这条串行关键路径，不是唤醒或汇合开销，换调度器省不掉。

## 未解决

- 0x020BEA00 / 0x020C43C0 的容量只是推测。
- 没有逐个读完作业记录的 vtable 槽 1：若某个作业按「当前是不是主线程」分支，让调用线程跑它会改变行为。
- 多线程下 Havok 逐位确定性没有静态证明。
