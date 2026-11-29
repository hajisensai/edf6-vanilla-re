# 范围伤害 ApplyAreaDamage 与地图建筑受伤（build steam-17055427）

EDF.dll，地址都是 RVA。静态分析，没有实机。

## 结论

**三层函数**

- 0x00542490 GameDamageInfo_ApplyAreaDamage(GDI*, Flag*, hitSet*, float 半径, u32 filterInfo, SceneObject* ignore)：做球查询（0x011A70B0）后调 0x00542860。16 处入边。
- 0x00542670 GameDamageInfo_ApplyAreaDamage_GdiRadius：半径取 GDI+0x58，0x0054279A 以 GDI+0x30 为中心球查询，0x005427BF 调 0x00542860。8 处入边。
- 0x00542860 GameDamageInfo_ApplyAreaDamageImpl(GDI*, Flag*, hitSet*, float 半径, filterInfo, ignore, 查询结果)：把 GDI 拷到栈上，逐个命中体取 body（0x011AD2E0）→ SceneObject，0x00542FD4 调 0x00541FF0 入局部队列，0x0054301D 调 0x00543920 同步结算。

**0x00542860 的 5 个调用点**

| 调用点 | 来源 | 半径 |
|---|---|---|
| 0x0023250E | 子弹命中 | 子弹命中尺寸，**不一定是爆炸** |
| 0x00429DD7 | 某敌人动作 | 先写进 GDI+0x58 |
| 0x005425D6 | 0x00542490 | 参数 |
| 0x005427BF | 0x00542670 | GDI+0x58 |
| 0x00543326 | 由 0x0044BB16 调用的函数 | GDI+0x58 |

- 所以 0x00542860 函数头是所有范围伤害的汇合点；要只取爆炸，需要按 GDI 标志或 GDI+0x58 > 0 过滤掉 0x0023250E 的「有尺寸直击」。

**GDI 字段**（见 shared/types/GameDamageInfo.tsv）

- +0x10 攻击者 weak_ptr，+0x24 攻击方队伍，+0x30 爆心（w=1），+0x40 冲击方向，+0x50 伤害，+0x54 命中尺寸，+0x58 爆炸半径，+0x60 u16 标志。
- 标志位（来自写入点，含义按行为推断，未逐条核）：0x02 爆炸弹，0x01 破坏建筑（半径 ≥ 3 m 或武器标了破坏建筑），0x04 强制破坏，0x20 不做敌我过滤。0x00542B67 / 0x00542E4D 另外测试 0x1000 位，含义未定。

**地图建筑怎么挨这一下**

- 0x00543920 对每个目标依次调 vtable +0x50 / +0x48 / +0x58。
- MapObject_Base（vtable 0x0176A650）槽 9 = 0x00127160，内部调槽 13 = 0x001267A0：耐久 obj+0x19C 减 GDI+0x50。只有标志 0x01，或 def（obj+0x1C8）类别 ∈ {2, 4, 5, 6} 时才扣（0x001268C1），之后由 0x00126EF0 判倒塌。

## 怎么确认的

- 调用关系：对 0x00542860 的交叉引用，5 处逐个看半径来源。
- 0x00542670 的半径与中心、0x00542860 内的拷贝 / 入队 / 结算调用、0x00543920 的三次 vtable 调用、MapObject_Base 的 vtable 槽位：逐条核对。
- 来源笔记：edf6-all-forces docs/map-redesign-re-fmbrt.md §3（引用 decoy-blast-re.md、drill-re.md），经 map-redesign-re-refute.md 抽查。

## 未解决

- GDI+0x60 各位的确切含义：抽查时在 0x00542860 里只看到 0x1000 位的测试，0x02 / 0x01 的判断点还没追到。
- 联机时每个客户端是否都会对同一颗弹执行 0x00542860。
