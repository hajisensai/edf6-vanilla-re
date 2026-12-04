# 子弹的每帧列表与模型空指针（build steam-17055427）

来源：edf6-all-forces `docs/plugin-bullet-model-re.md`（静态分析，未实机）。H = 汇编直接读到。

## 结论

- 场景对象 +0x1A bit0 置位后挂在场景管理器列表 +0x420 上，0x011978D0 每帧对其调 vtable 槽 3。0x00118A4B0 置位，0x00118A3E0 清位。子弹类构造会自己请求进列表。
- 下列类的槽 3 每帧用 0x01100B90 给模型写姿态且不判空，模型由 InitParam +0x190 提供；调用方不填它就会在写 [model+0xB0] 处崩溃：

| 类 | 槽 3 | 模型字段 |
| --- | --- | --- |
| GrenadeBullet01（含 _MapNoDamage） | 0x002648F0 | +0x1170 |
| NapalmBullet01 | 0x00264020 | +0x1170 |
| MissileBullet02 | 0x0026E260 | +0x1348 |
| Volcanicrock01 | 0x002716A0 | +0xF20 |
| BombBullet01 | 0x00296020 | +0x1088 |
| SmokeCandleBullet01 | 0x002A80D0 | +0x1410 |
| SupportUnitBullet01 | 0x002ADB60 | +0x1440 |

- MissileBullet01（槽 3 0x0026A810）会判空（0x00269661），不在表里。
- RocketBullet01、BeamBullet01、LightningBullet01、PlasmaBullet01、LaserBullet02、FlameBullet02 的槽 3 与渲染 lambda 只读写内嵌成员，不读模型指针，没有模型也安全。
- 对没有模型的这类子弹，生成后判断「槽 3 在表里且模型字段为空」就清 bit0 退出列表；代价是槽 3 的姿态和随帧特效不跑（GrenadeBullet01 的伤害、移动、爆炸在槽 5 0x00264AB0，不受影响）。更根本的做法是补上模型。

# 载具伤害的 HP 写回段

- ApplyDamage 0x00547C30 处理所有对象的伤害消息 0x10000000：0x00548109 读原始伤害，0x00548134..0x00548152 算出 HP 变化量（受击为负），0x00548156 已死亡则跳过，之后把变化量加到 +0x2F8，再夹到 [+0x2F0, +0x2F4] 后写回（0x0054816A..0x0054817A）。
- 在线时只有伤害权威机结算扣血（0x00547E1D 调 0x007748F0，非权威副本把伤害转发后返回）。载具的权威机是注册 owner（+0x128 bit0 为 0 的那台）。
