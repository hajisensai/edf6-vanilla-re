# 主窗口与输入法（build steam-17055427）

来源：edf6-all-forces `src/ime_window.h`，逐条对照汇编重核。全部是静态结论。

## 结论

- 主窗口建好后就没有输入法：0x01183470 先用 ImmGetContext 取出上下文存到 0x02135FF8，再用 ImmAssociateContext 传空摘掉。所以在窗口上自己画的输入框收不到中文输入，除非把上下文接回来。
- 原版文本框打开时由 0x007D0910 登记到 CTsfManager 单例（0x020B39B8），装上消息钩子 0x007D2C40，然后给窗口发自定义消息 0x1000。推测用消息是为了让接回动作在窗口线程里做。
- 钩子收到的消息：
  - 0x1000：调 0x01183160(1) 接回上下文，再用 0x007D0B50 初始化文本服务。
  - 0x1001：调 0x01183160(0) 摘掉。
  - WM_IME_STARTCOMPOSITION、WM_IME_ENDCOMPOSITION、WM_IME_COMPOSITION：只分给文本框，不再交给 DefWindowProcW，系统自带的组字窗口因此不会出现。
  - WM_IME_SETCONTEXT：把 lParam 清 0，关掉系统自带的输入法界面。
- 0x021360BA 记录当前是接回还是摘掉。

## 怎么确认的

- ImmGetContext、ImmAssociateContext、SendMessageW、DefWindowProcW、CoCreateInstance 都按导入名确认；CTsfManager 由 RTTI 确认。
- 0x01183470、0x007D0910、0x007D0B50 各自只有一个调用者。

## 未解决

- CTsfManager +0x08 的具体接口类型。
- 副窗口句柄 0x021360B0 在什么情况下非空。
