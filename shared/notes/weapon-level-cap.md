# 联机武器等级 / 护甲上限（build steam-17055427）

来源：edf6-all-forces `docs/weapon-level-cap-re.md`。静态分析为主（逐条读汇编，CONFIG.SGO 只读），置信度写在各条后面。

## 结论

- 上限是数据（H）：当前模式（ModeList 的一项，GS+0x148 指向）成员 7 每个难度一行，元素 6 是武器上限、元素 7 是护甲上限。每台机器用本地 config 自己算，不由房主下发。
- 武器：0x000D8850 GameMode_GetWeaponLevelCap 读难度 GS+0x4C、调 0x000D7B60 取进度，尾跳 0x000E2710 ModeConfig_WeaponLevelCap。元素 6 不是列表或插值结果小于 0 时返回 -1（无上限），否则 ×0.25×100 取整成界面等级。
- 护甲：0x000D8130 GameMode_GetArmorCap 尾跳 0x000E06B0 ModeConfig_ArmorCap，读元素 7。0x000E06B0 只读 cfg+0x18 的模式节点。
- 进度 0x000D7B60 = GS+0x48（任务在列表中的序号）/（任务数 − 1），任务数 ≤ 1 时为 0。
- 离线模式的元素 6、7 是整数 0，两个函数都返回 -1。原版任务包２联机模式的炼狱难度把元素 6 写成 `[-1.0, -1.0]`，这是 EDF.dll 自己的「无上限」写法。
- 0x000D7700 GameMode_EnemyDamageScale 在本 build 是恒等映射（原样返回参数）（H）。

## 生效标志 GS+0x14FC8（H，全部 8 处读写）

- 写：0x007865A0 OnlineSession_UpdateLevelCapFlag（每帧经 0x00788460）在 0x00786A62 / 0x00786A80 按房间武器开关 [会话+0x1678] 和 0x000D8850 写 1 / 0；0x008F2290 HUiRoom_Ctor 在 0x008F2747 清 0；0x00901100 HUiRoom_RefreshState（0x008F4062 与 HUiRoom 槽 1 0x008FE240 调）在 0x009016FF 按房间属性 0x00747420 写。
- 读：0x008BC850 HUiHQWeaponSelect_OverCapPredicate（`_Func_impl` vtable 0x01806918 槽 2）先在 0x008BC863 读标志，再调 0x000D8850，0x008BC873 用无符号比较（所以 -1 永远不超限）；0x0095B1E0 Weapon_IsOverLevelCap 同一比较，只被 0x00885603、0x008AD203 调用，用于武器名的超限染色；0x00744AB0 RoomMember_WeaponOverCapFlags（0x007468C0 调）在 0x0074564B 读；0x00747380 在 0x0074739E 读，无直接调用者。
- 生命周期：标志只在联机房间里维护，进房间界面清 0，界面开着时每帧刷新；离开房间不清。

## 选武器界面与模式表成员 8（H）

- 0x008B4280 HUiHQWeaponSelect_Ctor 读模式节点 `[node+[node+8]+0x68]`（成员 8）。0x008B43F6 的条件跳转在成员 8 为 0 时跳过挂谓词，这是线下不限制的唯一分支。
- 成员 8 = 是否联机：CONFIG.SGO 里 GameMode_Scenario / Offline_MissionPack01/02 为 0，OnlineScenario / Online_MissionPack* 为 1。

## 护甲上限的效果点（H）

- 0x000D8130 的调用者：0x007865A0 的 5 处、出击发送 0x0078EAB8、房间界面 0x00902783、脚本绑定 0x000AC1A0（结果丢弃）。
- 唯一效果：发送方在序列化器 0x00773840 的 0x00773871 把记录里的护甲点数截到上限（上限 ≥ 0 时取 min）。武器不降级（0x007738F6..0x00773912 原样写 6 把）。接收方 0x00790600 在 0x007907F5 读出记录头里的上限后丢弃。

## 房间开关（H）

- 武器 GS+0x14C4C = [会话+0x1678]，护甲 GS+0x14C50 = [会话+0x1674]；客人在 0x007893F4 / 0x00789466 收到。
- GS+0x6E58 不是上限本身：非 0 时建房 0x008FBBC0 把两个开关强制为 1，房间设置界面 0x0091D465 只在它为 0 时允许改开关。脚本 UnlockArmorWeaponLimit（0x0070FF30）只在联机且原值非 0 时把它写 0。

## 未解决

- 0x00747380 没有直接调用者，可能经函数指针调用（L）。
