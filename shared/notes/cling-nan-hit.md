# Cling 着地探测吃到非有限命中（build steam-17055427）

来源：edf6-all-forces `docs/nan148-re.md`（测试站反馈 #148）。置信度：H = 汇编 / 转储 / 实机日志直接证实；M = 多条证据推出；L = 推测。

## 结论

- 写入方（H，实机）：0x006DB200 CharacterControl_Cling_Update 的着地探测分支在 0x006DB51C 调 0x011B1A00（只设刚体位置）写入 NaN。两次实机 NANWRITE（巨蚁、巨蛛）栈都是 0x006DB521 ← 0x004A923D（InsectBase 每帧调 Update）。写入时 ctrl+0x50（附着法线）已是 NaN，ctrl+0x70 = 1、+0x73 = 0（着地、本步无接触，走探测分支）。关掉插件的对象多线程同样出现，与多线程无关。
- NaN 来源（M，排除法）：探测分支里 ctrl+0x50 直接取收集器保存的命中法线，之后只在平方和非 0 时归一化。有限法线在任何 MXCSR 下都归一化不出 NaN，所以 NaN 来自 Havok 最近点查询 0x011AA560（world vtable +0x1C0）返回的 hknpCollisionResult 本身。
- 为什么 Havok 给出 NaN（L）：多次出现在同一地图同一位置附近，像是碰撞网格的退化三角形（面积 0，法线 0/0）。
- 后果链（H，卡死转储）：NaN 位置的昆虫仍算活着，音频线程 0x0101F1EC Audio_Compute3DPan 拿到 NaN 方位角，在 0x0101F9B9 的角度回绕循环（小于 -180 就加 360）里永不退出，并持有 0x020F4B70 g_AudioCriticalSection；游戏线程在 0x01084B8E（经 0x00FF5918）等这把锁，整局卡死。不卡死时激光瞄准射线扫到 NaN 刚体，在 hknpCompoundShape 遍历 0x00DC9B90 崩溃。

## 收集器与查询

- FitTargetCollector：vtable 0x017E74C8，只在 0x006DB3AA 构造。槽 4 0x006DBC90 是 add-hit：先跑表面过滤（Cling +0xC0），再交 0x00D93980 只保留 fraction 最小的一条（hit +0x00..+0x6F 整份复制到 collector +0x30）。字段见 `types/FitTargetCollector.tsv`。
- 0x00D93980 自己会拒收非有限 fraction，但不检查点和法线。
- Cling +0xC0 是 `ut::Function<bool(Body*, const Vector&)>`，默认持有 InvalidHolder（vtable 0x017E7500：槽 5 是否有效，槽 1 调用）；过滤只读法线。
- hknpCollisionResult 布局见 `types/hknpCollisionResult.tsv`。
- Cling 探测分支（H）：0x006DB32A 起（+0x70 = 1 且 +0x73 = 0 且 +0xB8 = 0），半径取 +0xB0 + +0xB4 做查询；有命中时附着法线取命中法线、位置 = 点 + 法线 × +0xB0 × 常量，0x006DB51C 写入；无命中走 0x006DB527（+0x70 = 0，+0x75 置位时附着法线复位为 (0,1,0)）。

## Havok 体与运动

- 0x00DAB170 HavokWorld_GetBody（world vtable +0x80）：`[world+0x18] + (id & 0xFFFFFF) * 0xB0`。
- 0x00DABA20 HavokWorld_GetMotion（world vtable +0xF8）：`[world+0x158] + id * 0x80`。
- hknpBody +0x30 平移、+0x80 motionId（已在 `types/hknpBody.tsv`）；hknpMotion 字段见 `types/hknpMotion.tsv`。
- 0x011B1A00 / 0x011B15B0 / 0x011B1300：Body 包装的设位置 / 取位置 / 取线速度（已在函数表）。

## GiantSpider 状态机（M）

- obj+0x1CF0 是状态机，0x0043AE30 切换状态。0x0043BC10 刚体贴骨骼 `*(obj+0x1D30)+0xE0`，0x0043CCC0 只按偏航重建矩阵，0x0043CAF0 下落。

## 未解决

- NaN 命中具体来自哪块碰撞网格（需要带命中刚体 id 的实机日志复核）。
- 0x0101F9B9 的回绕循环本身没有改，只是不再有 NaN 输入。
