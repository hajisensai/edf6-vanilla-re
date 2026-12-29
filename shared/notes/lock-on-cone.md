# 武器锁定视锥检测（build steam-17055427）

EDF.dll，地址均为 RVA。由静态分析与私有映射离线逐位对比确认。

## 结论

**入口与调用点**

- `0x0022DF30` `LockOn_TestCone(out, target, cone)`：判定单个锁定点（`types/LockTarget.tsv`）是否落在武器视锥（`types/LockCone.tsv`）的有效范围与张角内。
  - 全镜像共 3 处直接调用：`0x0022E5F8`（位于 `0x0022E5CB`）、`0x006941C3`（位于 `0x006934F0`）、`0x006964C2`（位于 `0x006963A0`）。
- `0x0022DC10` `LockOn_CheckTargetRelation(target, coneTeam)`：无栈帧叶函数（不在 `.pdata` 中），被 `0x0022DF30`（`0x0022DFAF`）、`0x0022E4A0`（`0x0022E4D9`）、`0x0022E510`（`0x0022E561`）调用。

**筛选顺序与判定规则**

1. **开关与种类掩码**：先检查 `target+0x2A` 非零；再按 `target+0x00`（`kind`）核对 `cone+0x58` 的 bit 0（`kind == 0`）或 bit 1（`kind == 1`）。
2. **阵营关系（`0x0022DC10`）**：检查 `target+0x29` 非零、`coneTeam != -1`、宿主 `owner = [target+0x08]` 的阵营号 `[owner+0x314] != -1`；经 `g_TeamManager`（`0x020B2978`）查 `TeamRow.relations`：
   - `kind == 0`：要求宿主未死亡（`[owner+0x2E8] == 0`）且关系值为 `2`（敌对）。
   - `kind == 1` 或 `2`：要求关系值为 `1`（友方）。
   - 其他 `kind` 直接返回 `false`。
3. **射程与前半球**：计算 `d = target.position - cone.world_matrix[3]`：
   - 距离平方 `(dy*dy + dx*dx) + dz*dz` 超过 `(cone.max_range * target.range_scale)^2` 时拒绝。
   - 前向投影 `lz = dot(cone.world_matrix[2], d)` 小于 `0` 时拒绝。
4. **局部投影与偏航/俯仰角**：
   - 原版在栈上先转置 `cone.world_matrix` 的前三列再与 `d` 相乘，等价于直接计算 `lx = dot(row0, d)`、`ly = dot(row1, d)`、`lz = dot(row2, d)`（重复算了一次 `lz`）。
   - 通过 `atan2f` 导入桩 `0x012DA90C`（IAT `0x01756450`，`api-ms-win-crt-math-l1-1-0.dll!atan2f`）分别求 `|atan2f(lx, lz)|` 与 `|atan2f(ly, lz)|`（两个参数均为 `0.0f` 时直接取 `0.0f`），分别与 `cone+0x40`（`max_yaw`）和 `cone+0x44`（`max_pitch`）比较。
5. **输出**：全部通过时写入 `out+0x00 = yaw`、`out+0x04 = pitch`、`out+0x10 = lz / target.range_scale` 并返回 `true`；拒绝时不修改 `out`。

## 怎么确认的

- 对 `0x0022DC10`、`0x0022DF30` 反汇编核对全部内存偏移、常量与导入表项（`0x01756450 -> atan2f`、`0x020B2978 -> g_TeamManager`）。
- 全 `.text` 节扫描直接 `E8` 调用定位两者的全部直接调用点。
- 在 `edf6-all-forces` 的 `tests/native_body_math_test.cpp` 中，对私有映射的真实 `EDF.dll` 运行 8000 组随机与边界样本对比，上述语义与原版 `0x0022DF30` 在返回值与输出缓冲区上逐位一致。

## 未解决

- `out` 结构中 `out+0x08`、`out+0x0C` 的用途（由调用方写入或保持未动，本函数不读写）尚未完整标注。
- 三个调用方 `0x0022E5CB`、`0x006934F0`、`0x006963A0` 的上层武器锁定列表排序逻辑未展开。
