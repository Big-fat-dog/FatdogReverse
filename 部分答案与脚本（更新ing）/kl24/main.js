/*
一个都检测不出来。。。
这关的设计不是很好，我也懒得改了。
这里直接说一下检测点：
1. ptrace，frida作为调试器，在附加到app进程（利用attach模式）时会短暂修改Tracerpid导致其非零，过程很快，注入成功就会把这个值改回0.
equuleus:/ $ cat /proc/16978/status
Name:   .fatdog.reverse
Umask:  0077
State:  R (running)   #第二个检测点
Tgid:   16978
Ngid:   0
Pid:    16978
PPid:   736
TracerPid:      0    #在这里！
Uid:    10283   10283   10283   10283
Gid:    10283   10283   10283   10283
FDSize: 128
Groups: 3003 9997 20283 50283 99909997
VmPeak:  5832044 kB
VmSize:  5430796 kB
VmLck:         0 kB
VmPin:         0 kB
VmHWM:    225840 kB
VmRSS:    225832 kB
RssAnon:           85132 kB
RssFile:          132848 kB
RssShmem:           7852 kB
VmData:  1253636 kB
VmStk:      8192 kB
VmExe:        28 kB
VmLib:    183420 kB
VmPTE:      1268 kB
VmPMD:        40 kB
VmSwap:        0 kB
Threads:        21
SigQ:   0/21546
SigPnd: 0000000000000000
ShdPnd: 0000000000000000
SigBlk: 0000000080001204
SigIgn: 0000002000000001
SigCgt: 0000000e400084f8
CapInh: 0000000000000000
CapPrm: 0000000000000000
CapEff: 0000000000000000
CapBnd: 0000000000000000
CapAmb: 0000000000000000
Seccomp:        2
Speculation_Store_Bypass:       unknown
Cpus_allowed:   ff
Cpus_allowed_list:      0-7
Mems_allowed:   1
Mems_allowed_list:      0
voluntary_ctxt_switches:        52118
nonvoluntary_ctxt_switches:     1592


所以合理的检测应该是做一个一直挂起的状态或者另起一个线程啥的，大意了。
另外，通常解决这个的方案是：利用spwan模式+hook libc里的ptrace，让他默认返回0.

2. state检测，这个也是和进程相关的，还可以看上面罗列出来的信息。
定义：根据 Linux 进程状态的语义，State 字段显示 t 或 T 代表进程处于停止状态。其中 t 专门指被调试器/追踪器（ptrace）暂停，T 则通常指收到 SIGSTOP 等信号而停止。
检测state是否为t，即可判断是否被调试。问题也是一样的，检测没做持久化导致不太合理。

3.父进程链检测
定义：根据 Linux ptrace 的规范，当 frida-server（或其辅助进程 frida-helper）调用 PTRACE_ATTACH 附加到你的应用进程时，内核层面确实会建立一个临时的“追踪者-被追踪者”关系，在某些内部视角下被追踪者会看起来像是追踪者的子进程。
但是，这个关系是内核调度用的，并不会改写被追踪进程自身通过 getppid() 或 /proc/self/status 读到的 PPid 值。

结果如下，所以这个检测设计也是不太行
equuleus:/ $ ps -A | grep fatdog
u0_a283      16978   736 5429624 211224 0                   0 S com.fatdog.reverse
equuleus:/ $ ps -A | grep fri
root         15895  8429  132592  54848 0                   0 S fri167

大肥鱼锐评：/proc/self/status 里的 PPid 字段反映的是进程在用户空间的父子关系。你的应用进程是由 Android 的 Zygote 进程 fork 出来的，它的 PPid 自始至终都是 Zygote（或对应的父进程），不会因为 frida-server 用 ptrace “路过”了一下就变成 frida-server 的 PID。

所以怎么改才算合理？
目标进程被一个持续存在的父进程启动并控制。在这个场景下检测。
比如调试器如gdb server，ida，dbg啥的调试这个app，只要搞清楚父子进程关系，就能进一步确认是否有异常。
不过这样又变成如何在进程中找那些调试器的pid了。。。

4.status完整性
这个没什么好说的，防止你伪造的不完整（bushi
*/

function print_ans() {
    var address = Module.findBaseAddress('libice.so')
    var funcaddr = address.add(0x178C)
    var JNIEnv = Java.vm.getEnv()
    var func = new NativeFunction(funcaddr, 'pointer', ['pointer', 'pointer'])
    var jstringRet = func(JNIEnv, ptr(0));
    //JNIEnv->GetStringUTFChars(env, jstring, isCopy),反过来利用一下。
    console.log(JNIEnv.getStringUtfChars(jstringRet, null).readCString())
}