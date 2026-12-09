# RAB 档案、每档案贴图表与 HD 贴图流式读入（build steam-17055427）

EDF.dll，地址都是 RVA。只做了静态分析，没有实机。

## 结论

**档案打开与缓存**

- 0x0110B460 ResourceArchive_Open(handle*, 路径, r8, r9)：先按路径在 g_ResourceArchiveCache（0x02135870）里找；没有就暂停流式线程（0x01133FC0 置 1）、由 0x01109A60 建档案并读入、再恢复（置 0）。
- 引用计数在 archive+0x80，计数到 0 时释放档案（0x0110C970，细节未核）。
- 地图 `.rab` 走 0x00117F90 Map_Load → 0x00190770 → 0x00192870（先判文件存在）→ 0x0110B460。
- 载具 / 敌人模型（0x006BC075）、任务加载线程（0x007A052A）调同一个 0x0110B460，r8 / r9 也是同样两个全局（0x02136FF0 / 0x02139A90）。所以地图 RAB 与模型 RAB 共用同一个缓存、读取器、分发和加载函数。

**逐成员分发**

- 读取器 sgm::res::SgmResStreamArchiveReader（vtable 0x01A3AEC8），在 0x01109A60 里是栈对象。字段：+0x90 / +0x98 打开参数，+0xA0 目录表对象（缓存节点 +0x48），+0xA8 档案路径。
- 读取器基类按文件表顺序只读非 HD 成员（表项 flag&1 的跳过），每个成员调槽 3 = 0x0110AD70：
  1. 0x0110A940 取 / 建本档案该目录的资源表，另取一张 TEXTURE 表；
  2. 按目录名在 g_ResourceLoaderRegistry（0x021358E8）查加载函数：MODEL → 0x01107DB0，TEXTURE → 0x01110E80（0x010FFC50 注册）；HD-TEXTURE 没有加载函数；
  3. 名字含 `.lod.`（0x01A3AEF0）时去掉 `lod.`，并把档案路径作为第 3 参数传给加载函数；否则传 0；
  4. 结果非空时，在全局锁 g_ResourceTableLock（0x021358F8）里写表槽：key 是 0x000452F0 转出的**大写**名（只转 ASCII），旧槽经 0x0110C680 释放，新槽是游戏自己的计数块 {uses, weak, ptr}。

**贴图表**

- 每个档案每个目录一张 MSVC `std::map<std::wstring, Slot>`。节点 +0x20 key，+0x40 计数块，+0x48 TextureResource*。
- key 大写，所以模型贴图名大小写不敏感（ASCII）；HD 查找用原始大小写，区分大小写。
- 0x0110C680：原子减 uses，1→0 时调 TextureResource vtable 槽 0（0x01110E30，删除析构）。

**材质绑定**

- MODEL 加载 0x01107DB0 → 0x01108100 → 每个材质 0x0110F110 ModelResource_BindMaterialTextures。第 7 个参数是本档案的 TEXTURE 表。
- 每个贴图槽：
  - filename 为空时取表里第一个元素；
  - 否则加全局锁，0x0110F640 调 0x00195D30（通用 std::map<wstring>::find）；命中才跳到第二次查找 0x0110F70F，从节点 +0x48 取 TextureResource；未命中则贴图为空（0x0110F6FF）。
  - 非空时 0x0110FDB0 绑定。
- 0x0110FDB0 只把 TextureResource+0x18 / +0x20（GPU 贴图的 std::shared_ptr）复制进材质并加引用。**材质不保存 TextureResource\***；TextureResource 本身由所属档案的表槽持有。
- 0x00195D30 有 40 个调用者，是通用函数，不能钩入口。若要让多个档案共用一个贴图池，必须同时替换 0x0110F640 和 0x0110F70F 两处调用：只换一处，第二次查找会在本档案表里查不到，把 end 哨兵当节点读 +0x48。

**HD 贴图**

- 0x01110E80 ResourceLoader_Texture：新建 0x38 字节的 TextureResource（vtable 0x01A3B0E8），先用内存里的 lod 数据建贴图（0x01121480）。
- 第 3 参数（档案路径）非 0 时：0x01133C50 取 / 建该档案的流式记录，再 0x01134B10 用去掉 `lod.` 的名字排一个 HD 请求。
- 0x01134B10 先 0x00071230 在档案排序索引里二分查名字；**返回 -1 就不排请求、返回 false**，调用方不看返回值。所以 HD 成员缺失时 lod 贴图照常使用，不出错。
- 工作线程 xgl::ren::StreamResourceManager 槽 0 = 0x01133950：只看退出标志（+0x30）和暂停计数（+0x34），从请求链表取请求，调请求 vtable（0x01A3BFB0）槽 1 读入、槽 2 替换贴图持有者内部的接口指针，所有共有该贴图的材质都能看到。
- 在注册（0x01110E80 → 0x01134B10）和工作线程（0x01133950）上没有任何画质判断：HD 无条件流式读入。读入内部 0x011334F0 以下没有穷尽。
- 名字不带 `.lod.` 的 TEXTURE 成员不走 HD 注册，也不为该档案打开流式记录。

## 怎么确认的

- vtable 与类名：RTTI（见 shared/data）。
- 分发、查表、绑定：逐条核对调用点、参数寄存器与比较分支；0x0110F110 序言的帧布局确认 rbp+0x160 是第 7 个参数。
- HD 回落：0x01134CD7 对 -1 的比较与失败分支。
- 来源笔记：edf6-all-forces docs/map-redesign-re-rabtex.md，经 map-redesign-re-refute.md 抽查。

## 未解决

- 0x0110C970 档案释放时是否逐槽释放。
- 从 0x0110B460 的 handle 取到目录表对象的确切偏移。
- 0x011334F0 内部有没有按画质跳过 HD mip。
