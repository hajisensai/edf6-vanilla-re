# GameObject 构造与 game_object_camera_setting（build steam-17055427）

## 结论

- GameObject 构造 0x00545670 在 0x00545ADA 无条件调 0x0054DDF0（GameObject_LoadCameraSetting）。
- 0x0054DDF0 先看对象的 SGO 变体（+0x100）和类型序号（+0x110）：
  - 序号为 0xFFFF（没有 SGO 数据）时整段跳过（0x0054DE2E）。
  - 否则按键名 game_object_camera_setting（字符串 0x017CDBB8）查键；查不到（0x0054DE75 返回 -1）得到空值（0x0054DEC1）。
  - 随后取空值的第 0 项，类型序号仍是 0xFFFF，0x0054DEEE 判空，跳到 0x0054E350，经 0x012DA768 抛 C++ 异常。
- 因此带 GameObject 基类、有 SGO 数据的对象，其 SGO 必须带 game_object_camera_setting，缺了构造时抛异常。
  插件侧 noexcept 的创建路径会直接 terminate。
- 不经 0x00545670 的类不受影响：例如 DemoIndirectFire 的基类构造是 0x00548EF0（它不在 .pdata 范围内），这类 SGO 可以没有该键。
- 相机其余部分见 edf6-all-forces docs/camera-re.md。

## 怎么确认的

汇编核对 0x00545ADA、0x0054DE2E、0x0054DE75、0x0054DEC1、0x0054DEEE、0x0054E350 几处分支；实机里缺键的 SGO 在武器对象克隆时必现 abort，
补上键后消失（edf6-all-forces docs/edf41-hector-split-models.md 2026-11-30 一节）。

## 相关条目

functions: 0x00545670、0x0054DDF0、0x012DA768；data: 0x017CDBB8；types/GameObjectBase.tsv: +0x100、+0x110。
