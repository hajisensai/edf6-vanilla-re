# 联机房间：成员表、就绪标志、踢人（build steam-17055427）

来源：edf6-all-forces `src/room_native.cpp`，逐条对照汇编重核。全部是静态结论，本篇没有实机记录。

## 结论

- 成员表在界面对象 `ui::HUiRoom`（vtable 0x0180AC40）里，不在 EOS lobby 对象里：+0x900 数据、+0x908 容量、+0x910 数量，每项是 16 字节的 shared_ptr。
- 每项指向 `ui::HUiRoom::MemberInfo`（vtable 0x0180AC00，0xA8 字节）：+0x10 名字有值标志，+0x18 名字（std::wstring），+0x98 指向用户对象的 weak_ptr。
- 用户对象 +0x18 是 EOS_ProductUserId；+0x10 的 bit2 表示房主。
- lobby +0x160 指向成员集合：集合 +0x18 / +0x20 是本机用户，+0x28 / +0x30 是房主（weak_ptr）。0x012BCF50 取前者，0x012BCEF0 取后者。
- HUiRoom+0x9D0 是就绪握手对象，它的 +4（即 HUiRoom+0x9D4）表示「还没锁定出击」：
  - 置 1：构造 0x0073D194；取消 0x0073D2D9；每帧更新里取不到房主时 0x0073E3A1。
  - 清 0：房主写完出击属性后 0x0073E828；客人在名单里找到自己后 0x0073DD6F。两处随后都把 state 写成 3。
  - 房主和客人都会经历 1 → 0，所以不能拿它判断谁是房主。
- 踢人 0x012BE770：先用 0x012BE580 判断本机是不是房主，不是就静默返回；是则调 EOS_Lobby_KickMember，完成回调是 0x012B9F70。
- 原版踢人界面：0x008FB620 弹确认框，回答交给 0x008F6B60。确认时如果 +0x9D4 已经是 0（已锁定出击），不踢。
- 0x012B8CC0 只更新本机记录的房主：清旧房主的标志、给新房主置位、改写集合里的 weak_ptr，不向服务器发请求。直接调用它不会真的换房主。转让请求是 EOS_Lobby_PromoteMember，调用点 0x012C0451 和 0x012C1B8E。

## 怎么确认的

- 两个界面类由 RTTI 确认；EOS_Lobby_KickMember（IAT 0x01755210）和 EOS_Lobby_PromoteMember（IAT 0x01755208）由导入名确认。
- 名字字段：0x00901D31 取成员名字，和 +0x18 的字符串比较，不同才赋值，然后把 +0x10 置 1。
- 0x0073E3A1 的条件：0x0073DA1E 调 0x012BCEF0，返回的指针为空时跳到这里。

## 未解决

- 用户标志 bit0 的含义。
- MemberInfo +0x08、+0x38、+0x40、+0x48 四组「有值标志 + 数值」对应哪个成员属性。
