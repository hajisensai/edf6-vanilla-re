# 阵营集合与最近敌人 / 士兵索敌遍历（build steam-17055427）

EDF.dll，地址都是 RVA。静态分析加离线对照（用一份等价实现对随机队伍与原版遍历比较答案），没有断点；来源是 edf6-all-forces 的 `src/target_grid.cpp/.h` 注释和 `docs/npc-ai-design.md`。

## 阵营管理器

- 管理器指针在 0x020B2978（g_TeamManager）。+8 锁，+0x38 行数组（每队 0x38 字节，types/TeamRow.tsv），+0x48 队数。
- 行：+0 是 std::set<GameObjectBase*> 的头（MSVC 树节点：左 / 父 / 右在 0 / 8 / 0x10，isnil 在 0x19，值在 0x20），+8 个数，+0x18 与各队的关系 int 数组（2 = 敌对），+0x28 关系个数。
- 集合的写入口：插入 0x005E2350 只被 0x005E0C52 调用（在 0x005E0B70 里，持锁），删除 0x005E2A70 只被 0x005E1CD8 调用（在 0x005E1C60 里，持锁）。另外 0x005E2950（拷贝）与 0x005E1AC0（销毁）会整体改变行或集合大小。

## 遍历

- 0x005E0F20：按队序走关系为 2 的队，每队集合按指针序，跳过 +0x2E8 非 0 或 +0x380 bit 7（NoTarget）的成员，对每个成员调 functor 的 vtable 槽 1。
- 最近敌人（GameObjectBase 槽 14，0x0054C4B0，仅在对象自身 update 里被调用）：functor vtable 0x017C2948，步进 0x0054A3B0。分数 = 与自身的 3D 距离；functor +0x38 置位时乘成员权重（+0x47C）；对 self+0x548 持有的那个再除以 self+0x538（弱化）；严格更小才替换最优，同分取先遇到的，NaN 不会替换。调用点 0x0054C506。
- 士兵自己的索敌：0x0059777B（AssultSoldier 槽 7 → 0x005E0F20，functor vtable 0x017D24C0，步进 0x00598C50）。每个士兵每次都走遍所有敌人，所以是 士兵数 × 敌人数 次打分。
- System 的两处 slot-5 update 调用点 0x0119940D / 0x01199BE3（`call [rax+28h]` 后 `or byte [rdi+18h],8`）：对象自己的 update 会移动对象，GameObjectBase::Update 0x0054BE40 不是移动的终点，派生类的 update 在它之后还会移动。

## AI 路线字段（士兵 / 载具 / 敌人相同）

- obj+0x4A8 是 AiRouteExplorerBase 的 shared_ptr（+0x4B0 控制块）。explorer 有四种：Simple（0x017D6A08）、Navigation（0x017D6940）、Mesh（0x017D68F8）、Escape（0x017D1F58）。
- 基类 AI 0x0054A000 每帧：清 +0x4D0 → explorer 槽 3 写下一点 +0x4C0 / +0x4D0 → explorer+0x2C（走完）就调 0x005478C0 清 +0x4A8。脚本的「等走完」只看 +0x4A8 == 0，所以路线非空是「受脚本控制」的可靠判据。
- 插件的只读追踪把士兵的 +0x4A8 当作「脚本路线」打日志，用来对照关掉自制 AI 时原版会不会停在路线上。

## 未解决

- self+0x548 在士兵上是队长弱引用，在索敌打分里是「持有目标」，两处是否同一字段只按偏移一致，没有逐项核。
- +0x4C0 / +0x4D0 的完整含义没有收录到 types。
