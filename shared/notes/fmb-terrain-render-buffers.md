# FMB 地形渲染缓冲（build steam-17055427）

EDF.dll，地址都是 RVA。静态分析加对地图文件的只读统计，没有实机。

## 结论

**加载链**

- Preload_Fmex ctor 0x001527D0 在 0x00152E1A 调 0x0010E8B0 FieldRender_Initialize（this = obj+0x10D8）：校验 FMB 魔数和版本 0x110，每个 chunk 投一个任务到 0x0010C7B0。
- 0x0010C7B0：
  - kind 2（压缩）先 0x0003F810 取大小、0x0003F6B0 解码，再调 0x0010D8A0；
  - kind 1 直接用文件字节调 0x0010D8A0；
  - kind 0 只建一个 0x50 字节的空节点。
- **解码缓冲在 0x0010D8A0 返回后立即释放**（0x0010C946..0x0010C986），CPU 端不保留顶点。

**leaf 对象与 GPU 缓冲**（0x0010D8A0）

- leaf = make_shared 的 0x1A0 字节块，数据从块 +0x10 开始（清零 0x190）。字段见 shared/types/FieldRenderLeaf.tsv、FieldRenderMesh.tsv：
  - +0x30 渲染对象，+0xF8 几何来源（draw 经它读几何），+0x140 顶点缓冲包装，+0x168 mesh vector（元素 0xA0）；
  - 每个 mesh：+0x08 索引缓冲包装，+0x30 32 字节网格常量，+0x50 splat 结构化缓冲（stride 0x50），+0x78 layer map 缓冲（stride 0x10）。
- 顶点 stride 0x18 = pos[3] + normal[3]，没有 UV（贴图坐标由 shader 按世界 xz 算）。索引是 u16 三角形列表，单个 leaf 最多 65535 个顶点。
- D3D11_BUFFER_DESC（经 0x0113F520 调 ID3D11Device::CreateBuffer）：
  - VB（0x0115F970）：Usage DEFAULT，BindFlags VERTEX，CPUAccessFlags 0；
  - IB（0x0115FDC0）：Usage DEFAULT，BindFlags INDEX，ByteWidth = 2n；
  - splat / layer map（0x01116820）：Usage DEFAULT，BindFlags SRV|UAV，MiscFlags BUFFER_STRUCTURED。
- 全部是 DEFAULT、无 CPU 访问：可以 UpdateSubresource，不能 Map；尺寸变化只能新建缓冲替换。
- 缓冲包装的内层对象（0x28 字节）：+0 ID3D11Buffer*，+0x18 ByteWidth，+0x20 count，+0x24 stride。
- draw 0x0010EE90：0x0010F8CE 调 DrawIndexed，IndexCount 每帧从 [[mesh+0x28]+0x28] 读。

**共享地形**

- 同一个 FMB 的多份摆放可以让副本的 leaf+0xF8 指向 donor 的 leaf（插件 TerrainShare 的做法），此时改 donor 的缓冲会影响所有副本。

**地块大小与材质**

- chunk 没有固定大小，由每个文件自己的 AABB 二叉树决定。原版平原远景 FMB 每个 leaf 只有 3–4 个顶点（边长约 125 m），沙漠图每 leaf 约 4100 个顶点（间距约 2.4 m）。常说的「1 m」是 splat（贴图混合权重）网格，不是几何精度。
- FMB 层表每层只记颜色、乘数、法线贴图 slice 下标和平铺朝向，没有材质名或类别；每格四角 RGBA8 权重。
- 原版 FMB 地面的渲染网格就是碰撞网格：对 6 张原版地图主地面做离线比对，渲染顶点与碰撞面竖直高差 p50 ≤ 0.002 m、p95 ≤ 0.012 m。

## 怎么确认的

- 加载链、缓冲描述字段、DrawIndexed 调用：逐条核对调用点与栈上 desc 的写入。
- 地块统计与渲染 / 碰撞高差：读本机地图文件的离线脚本（edf6-all-forces docs/map-redesign-re-fmbrt.md、map-redesign-re-colerr.md）。
- 抽查：map-redesign-re-refute.md。

## 未解决

- [[mesh+0x28]+0x28] 是否就是 IB 内层对象的 count。
- 替换 VB / IB 的安全时机（渲染线程何时放掉旧缓冲）。
- splat 记录 byte0（0..2）的含义；碰撞图元材质下标 0..5 的含义。
