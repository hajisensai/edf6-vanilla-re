# Havok（hknp）建体、地图碰撞体与 body quality（build steam-17055427）

EDF.dll，Havok 2020.1 hknp。地址都是 RVA。

## 结论

**hknpWorld 的三个子对象**

- 构造函数 0x00DA2020 hknpWorld::hknpWorld 在入口处写三个 vtable：
  - world+0x00 → 0x018BC720（RTTI hknpWorld，object offset 0）；
  - world+0x18 → 0x018BC740（object offset 0x18，**写接口**）；
  - world+0x20 → 0x018BC9C0（object offset 0x20，**读接口**，castRay 在它的第 54 槽）。
- 游戏的世界包装（HavokWorld）= g_SceneManager(0x020B2958 指向的对象)+0x10，另一个世界在 +0x130，两者都由 0x011AD340 Havok_World_Create 建。包装 +0x58 就是 hknpWorld 对象起点。
- 所以：写接口 = `*(HavokWorld+0x58) + 0x18`，读接口 = `*(HavokWorld+0x58) + 0x20`。不要把「+0x20 的读接口」当成 world 再叠 +0x18，那会落到 world+0x38（body 数组指针），取错就是野指针。
- 写接口里 `[this+0x20]`（即 world+0x38）是 hknpBody 数组，步长 0xB0；`[this+0x160]` 是 motion 数组，步长 0x80。

**写接口槽位**（vtable 0x018BC740）

| 槽 | RVA | 名字 | 依据 |
|---|---|---|---|
| 11 | 0x00DA5FB0 | createBody | 计时字符串 TtAllocateBody |
| 12 | 0x00DA8B00 | destroyBodies | LtDestroyBodies |
| 13 | 0x00DA58F0 | addBody | 以 (&id, 1, …) 调槽 14 |
| 14 | 0x00DA5170 | addBodies | LtAddBodies |
| 15 | 0x00DA72A0 | commitAddBodies | TtCommitAddBodies |
| 16 | 0x00DAE1B0 | removeBodies | LtRemoveBodies |
| 31 | 0x00E4FF50 | setBodyMass | API 命令 0x130200，见 soldier-mass-and-weapons.md |
| 34 | 0x00E51380 | setBodyShape | API 命令 0x160200 |
| 37 | 0x00E51280 | setBodyQuality | API 命令 0x190200 |
| 52 | 0x00DADAB0 | 重算 motion 质量（按功能命名） | API 命令 0x3A0200 |

- setBodyShape(iface, bodyId, shape, u8)：shape 与 body+0x78 相同直接返回；否则延迟释放旧 shape，经 0x00DE9630 更新 AABB / 质量。
- setBodyQuality(iface, bodyId, u8 quality, mode, stackArg)：写 body+0x89，再刷新 motion（0x00E52080）和缓存（0x00DAA430）。直接写 body+0x89 会绕过这两步。

**游戏的建体包装**

- 0x011AC750 Havok_World_CreateBody(HavokWorld*, out shared_ptr<Body>*, BodyCreateInfo*)：
  1. 从 desc+0x10 拷出 hknpBodyCinfo；
  2. desc+0x180 共享材质为空时用 0x011ACCD0 新建，desc+0x190 共享运动属性为空时用 0x011ACF60 新建，把两者的 id 写回 cinfo；
  3. 调写接口槽 11 createBody；desc+0 非 0 时再调槽 13 addBody；
  4. 分配 0x110 字节的 Body 包装（ctor 0x011B0580，+0xF0 bodyId，+0x100 HavokWorld*），用属性 key 0x8001 挂到 body 上。
- 共 21 个调用者，任务进行中随时在游戏线程上建体，属于原生用法。
- BodyCreateInfo ctor 0x011B0780：desc+0 默认 1（立即加入世界），+0x10 内嵌 hknpBodyCinfo（ctor 0x00DA0A10），+0xC0 / +0x110 是材质 / 运动属性模板，+0x180 / +0x190 / +0x1A0 三个 shared_ptr 清零。setter：0x011B1880 写 filterInfo（cinfo+0x10），0x011B1B50 写位置和四元数。
- hknpBodyCinfo 默认值（0x00DA0A10）：flags 0，qualityId 0xFF，motionPropertiesId 0xFFFF，单位四元数。
- Body 包装的其它方法：0x011B0940 AddToWorld，0x011B1710 RemoveFromWorld（写接口槽 16），0x0017E720 IsInWorld，0x011B15E0 GetShape，0x011B1240 / 0x011B1840 Get / SetFilterInfo，0x011B1AA0 / 0x011B1A70 SetShape（尾跳槽 34），0x006ED2D0 SetQuality（调槽 37）。

**碰撞层**

- 0x00D929F0 Havok_MakeCollisionFilterInfo(layer, group, subsystem, dontCollide)：bit0–4 layer，bit5–9 subsystem，bit10–14 dont-collide，bit15–30 group。
- 地形用叶子桩 0x00106120：其余参数清零、layer=0x11，结果 filterInfo = 0x11。0x001060B0（layer 24）/ 0x00106160（layer 6）只设 layer，其它参数沿用调用者。

**地图块怎么建碰撞体**

1. Preload_Fmex（vtable 0x0176BF88）ctor 0x001527D0：0x00152E91 经 0x0018DD30 在 MAD 里找 `<model>.hkt`；0x00152EA7 取地形 filterInfo（0x11），连同 obj+0x1240（havok_Body）、obj+0x1200（世界矩阵）交给 0x0013F400 生成 body 条目。
2. attach（vtable 槽 0 = 0x00153EB0）：`this+0x1240` 后尾跳 0x0017DD40，对 havok_Body+0xA8 的条目链表逐个调 0x0017D2A0。槽 2 = 0x00153E50 是卸载。
3. 0x0017D2A0：用 0x011B0780 建 desc，逐字段拷条目 cinfo，把 materialId 和 motionPropertiesId 改成 0xFFFF，再塞进共享材质 / 运动属性句柄，调 0x011AC750。**flags 和 qualityId 原样照抄文件。**
4. 地图路径不用 hknpPhysicsSystem。
5. attach 返回时本块 body 已全部建好并加入世界；从这里追加静态体时机和线程都与原版一致（物理步进 0x01198DA0 在同一游戏线程同步执行）。
6. 追加 body 若不带共享运动属性句柄，0x011AC750 会按 desc+0x110 新建，结果是动态体。

**单面还是双面**

- 原版 MAD 的地图 body cinfo 全部 flags=0、filterInfo=0（运行时另设）、qualityId=0（STATIC）：不带 FLIP_BACKFACE_COLLISIONS（0x2000）。
- 游戏代码里没找到往 cinfo flags 写 0x2000 的地方。hknp 段里 `bt …,0xd` 只在 0x00E5CC20 内（0x00E5CF59）命中，语义未定。
- 推论（未实机）：压缩网格三角形本身双面、无厚度；物体中心穿过地面平面后，穿透恢复会沿更浅的一侧继续往下推。焊接（0x80 / 0x100 / 0x200）只修内部棱边法线，不能防止穿过平面。

**body quality**

- 预设 id（反射枚举）：0 STATIC，1 DEBRIS，2 DEBRIS_TRIANGLE_WELDED，3 DYNAMIC，4 NEIGHBOR_WELDED，5 MOTION_WELDED，6 TRIANGLE_WELDED，7 WELDED，8 CRITICAL，9 VEHICLE，10 CHARACTER，11 GRENADE，12 PROJECTILE，13 FULL_CAST；FIRST_USER_ID 16，MAX 32，INVALID 0xFF。
- quality 库在 world+0x930：0x00DA2020 要么调 0x00E13BA0 新建（参数取 worldCinfo+0xD4 / +0xD5 / +0x84），要么直接用 worldCinfo+0x60 给的现成库。第 i 项在 lib+0x20+0x30*i（条目 ctor 0x00DF84C0），字段见 shared/types/hknpBodyQuality.tsv。
- worldCinfo 默认值（0x00DD2A80）：+0x84 / +0x85 / +0x86 = 1，+0xD4 / +0xD5 = 0；0x011AD340 不改。
- 本版本各预设的 requestedFlags 要点：DYNAMIC 不开 neighbor welding；CRITICAL 是唯一带 USE_HIGHER_QUALITY_CONTACT_SOLVING（0x40）+ CLIP_ANGULAR_VELOCITY（0x10000）的预设；FULL_CAST 加 0x2100。
- 谁用什么（建体立即数都落在 desc+0x26 = cinfo.qualityId）：
  - 碎片 0x002F9920 → 1 DEBRIS；0x004CD930 keyframed 体 → 1；
  - 0x0042B810 / 0x005284F0 / 0x00533930 / 直升机 0x00656E90 → 10 CHARACTER；
  - 虫类附着 0x006DA410 → 7 WELDED；
  - 地图与照抄资源 cinfo 的建体函数（0x0017D2A0、0x007C75D0、0x007C7C20 等）→ 资源里的值，地图是 0。
- 运行时改（经写接口 +0x128）：子弹物理体 0x002C5560 → 1；0x003C2380 → 7；0x003F9460 → 8（全游戏唯一用 CRITICAL 的地方）；布娃娃 0x006ED3F0 用每个部件数据里的值（[part+0x40]+0xCC），0x006ED480 模式切换在状态 2/3 设 3 DYNAMIC。
- 没有对象用 FULL_CAST。

## 怎么确认的

- vtable 与类名：RTTI complete-object locator（见 shared/data）；构造函数里三处 vtable 写入。
- 写接口槽位：各槽函数引用的 Havok 计时字符串和 API 命令 id。
- 0x011AC750 / 0x0017D2A0 / 0x00153EB0 / 0x006ED2D0 / 0x00E51280：逐条核对取写接口的偏移链（+0x58 → +0x18）、vtable 调用偏移和 desc 字段写入点。
- 反射枚举：EDF.dll 内嵌的 names / values 数组。
- 地图 body flags：解析原版 MAD 的 bodyCinfo 表。
- 来源笔记：edf6-all-forces docs/map-redesign-re-havok.md、map-redesign-re-addbody.md，经 map-redesign-re-refute.md 抽查修正（world 子对象偏移、quality 库建法）。

## 未解决

- 0x0013F400 是否把每条 body 的 filterInfo 改写成 0x11：只核到 0x11 被算出并传入，没核到写进条目。
- quality 条目两个 int（+0x28 / +0x2C）和 float（+0x24）的确切含义。
- 0x00E5CC20 里 0x2000 位的语义。
- Body 包装析构时是否自动 remove + destroy。
