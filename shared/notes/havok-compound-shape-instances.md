# 载图合成的 hknpCompoundShape 与 instance 布局（build steam-17055427）

## 结论

- 载图时游戏把同一个模型的多个 body 合并成一个 hknpCompoundShape：0x00142C40 调 0x00181420，组里多于 1 个形状才建 compound
  （构造 0x00DC3CF0，vtable 0x018A9860，对象 0x110 字节），只有 1 个就直接用那个形状。0x00142C40 由 0x0013F600 调用；0x00181420 的另一个调用者是 0x00157580。
- 分组键「同一放置对象 / 模型」是推测，没有逐条核对 0x0013F600 的分组条件，置信度低。
- 因此一个单独 body 在世界里可能不是顶层形状，而是合成 compound 的一个 instance。
  compound 的 shape+0x48 是 instance 数组的相对偏移，不是 geometry 指针，按 +0x48 的 geometry vtable（高度场 0x018BBB00）判断顶层形状时永远匹配不上它。
- instance 布局（遍历函数 0x00DC5760）见 types/hknpCompoundShape_Instance.tsv：+0x00 旋转四元数、+0x10 平移、+0x1E 标志（0x40 启用、0x08 有缩放）、+0x20 缩放、+0x30 子形状 i64 相对指针。
- 遍历只递归 dispatch 为 3 的子形状（0x00DC59FB 比较，递归在 0x00DC5D59）；其他子形状当凸体叶子送进凸体流水线。
  高度场（shape type 13）如果 dispatch 不是 3，就走到未实现的 convertVertexIdsToVertices 桩 0x00E30450，断言（0x00E30511）崩溃。所以高度场必须是 dispatch 3。
- shape key 的分层（外层 instance 占最高位，子 key 左移接在下面）只是沿用单层写法的推测，没有单独逆向，置信度低。

## 怎么确认的

运行时转储 compound：2 个 instance，其中一个的相对指针解出来是高度场；汇编核对上面各 RVA。
来源：edf6-all-forces docs/map-redesign-re-underlay-crash.md 第 2、5 节。

## 相关条目

functions: 0x00142C40、0x00181420、0x00DC3CF0、0x00DC5760、0x00E30450；data: 0x018A9860、0x018BBB00、0x018BDC48；types: hknpCompoundShape、hknpCompoundShape_Instance。
