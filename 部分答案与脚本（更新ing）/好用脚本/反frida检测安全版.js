/* ============================================================
 * Frida 检测绕过整合版（安全化 + 重定向/伪造二选一）
 * ============================================================ */
function bypassAll(verbose, soname, safeMode) {
    if (verbose === undefined) verbose = false;
    if (soname === undefined) soname = "libsun.so";
    if (safeMode === undefined) safeMode = true;
    var log = verbose ? console.log.bind(console) : function () {
    };

    var fakeMap = {
        "gmain": "jmain", "gdbus": "jdbus",
        "gum-js-loop": "jum-js-loo", "pool-frida": "pool-fridb",
        "frida": "fridb", "gadget": "jadget"
    };
    var keywords = Object.keys(fakeMap);

    var mapsFilterPattern = /frida|gum-js-loop|pool-frida|linjector|re\.frida\.server|frida-agent|gadget|gmain|gdbus/i;
    var contentPattern = /frida|gadget|gum-js-loop|pool-frida|gmain|gdbus|linjector|re\.frida\.server|frida-agent/i;

    var fakemaps = null;
    var fakemapsWritable = false;
    var fakemapsPtr = null;
    var fakeMapsContent = "";
    var mapsFds = new Map();          // ★ fd -> { redirected, offset }
    var taskFds = new Map();
    var generating = false;
    var hookedAddrs = new Set();
    var lastGenTs = 0;

    try {
        var ctx = Java.use('android.app.ActivityThread')
            .currentApplication().getApplicationContext();
        fakemaps = ctx.getFilesDir().getAbsolutePath() + "/clean_maps.txt";
    } catch (e) {
        fakemaps = "/data/local/tmp/clean_maps.txt";
        log("[!] 拿不到 Context，使用兜底路径:", fakemaps);
    }

    function getFakemapsPtr() {
        if (fakemapsPtr === null) fakemapsPtr = Memory.allocUtf8String(fakemaps);
        return fakemapsPtr;
    }

    function looksLikeMaps(s) {
        if (!s || s.length < 32) return false;
        return /[0-9a-f]{8,}-[0-9a-f]{8,}/i.test(s) && /[rw-][x-][ps]/.test(s);
    }

    function looksLikeMapsLine(line) {
        return /^[0-9a-f]+-[0-9a-f]+\s+[rw-][x-][ps]\s+/i.test(line);
    }

    // ========== 1. 实时生成干净 maps ==========
    function regenerateMaps(force) {
        if (generating) return fakeMapsContent;
        var now = Date.now();
        if (!force && fakeMapsContent && (now - lastGenTs) < 100) return fakeMapsContent;
        generating = true;
        try {
            var real = File.readAllText('/proc/self/maps');
            var clean = real.split('\n').filter(function (l) {
                return !mapsFilterPattern.test(l);
            }).join('\n');
            fakeMapsContent = clean;
            try {
                var f = new File(fakemaps, 'w');
                f.write(clean);
                f.close();
                fakemapsWritable = true;
            } catch (e) {
                fakemapsWritable = false;
                log("[!] 写文件失败，改为 read 层整块伪造:", e);
            }
            lastGenTs = Date.now();
            log("刷新干净 maps:", clean.length, "字节 ->", fakemaps, "writable=", fakemapsWritable);
        } catch (e) {
            log("regenerateMaps 失败:", e);
        } finally {
            generating = false;
        }
        return fakeMapsContent;
    }

    regenerateMaps(true);

    (function switchDir() {
        if (fakemaps.indexOf("/data/user") === 0) return;
        var waited = 0;
        var t = setInterval(function () {
            try {
                var app = Java.use('android.app.ActivityThread').currentApplication();
                if (app !== null) {
                    fakemaps = app.getApplicationContext()
                        .getFilesDir().getAbsolutePath() + "/clean_maps.txt";
                    fakemapsPtr = null;
                    clearInterval(t);
                    log("切到私有目录:", fakemaps);
                    regenerateMaps(true);
                }
            } catch (e) {
            }
            waited += 200;
            if (waited >= 5000) clearInterval(t);
        }, 200);
    })();

    // ========== 2. 端口拦截 ==========
    var connect = Module.findExportByName("libc.so", "connect");
    if (connect) {
        Interceptor.attach(connect, {
            onEnter: function (args) {
                try {
                    var sa = args[1];
                    if (sa.isNull()) return;
                    if (sa.readU16() === 2) {
                        var pbe = sa.add(2).readU16();
                        var port = ((pbe & 0xFF) << 8) | ((pbe >> 8) & 0xFF);
                        if (port === 27042 || port === 27043) {
                            log("[connect] 拦截端口:", port);
                            this.block = true;
                        }
                    }
                } catch (e) {
                }
            },
            onLeave: function (retval) {
                if (this.block) retval.replace(ptr(-1));
            }
        });
    }

    // ========== 3. open 系列（记录是否重定向） ==========
    function isMapsPath(p) {
        if (!p) return false;
        if (p === "/proc/self/maps" || p === "/proc/thread-self/maps") return true;
        return /\/proc\/[^\/]+\/maps$/.test(p);
    }

    function hookOpen(addr, pathIdx, name) {
        if (!addr) return;
        var key = addr.toString();
        if (hookedAddrs.has(key)) return;
        hookedAddrs.add(key);

        Interceptor.attach(addr, {
            onEnter: function (args) {
                try {
                    this.path = args[pathIdx].readCString();
                } catch (e) {
                    this.path = null;
                }
                this.isMaps = isMapsPath(this.path);
                this.redirected = false;

                if (this.isMaps && !generating) {
                    regenerateMaps(false);
                    if (fakemapsWritable) {
                        log("[redirect] " + this.path + " -> " + fakemaps + " via " + name);
                        args[pathIdx] = getFakemapsPtr();
                        this.redirected = true;
                    } else {
                        log("[open] maps 命中但文件不可写，走 read 层伪造 via " + name);
                    }
                }
            },
            onLeave: function (retval) {
                var fd = retval.toInt32();
                if (fd <= 0) return;
                if (this.isMaps && !generating) {
                    // ★ 记录 redirected 状态，read 层据此决定是否伪造
                    mapsFds.set(fd, {redirected: this.redirected, offset: 0});
                    log("[open] 记录 maps fd=", fd, "redirected=", this.redirected, "via", name);
                }
                if (this.path && this.path.indexOf("/task/") !== -1) {
                    taskFds.set(fd, this.path);
                }
            }
        });
    }

    hookOpen(Module.findExportByName("libc.so", "__open_2"), 0, "__open_2");
    hookOpen(Module.findExportByName("libc.so", "__openat_2"), 1, "__openat_2");
    hookOpen(Module.findExportByName("libc.so", "open"), 0, "open");
    hookOpen(Module.findExportByName("libc.so", "open64"), 0, "open64");
    hookOpen(Module.findExportByName("libc.so", "openat"), 1, "openat");
    hookOpen(Module.findExportByName("libc.so", "openat64"), 1, "openat64");

    // ========== 4. read：重定向成功则跳过，失败才伪造 ==========
    var read = Module.findExportByName("libc.so", "read");
    if (read) {
        Interceptor.attach(read, {
            onEnter: function (args) {
                this.fd = args[0].toInt32();
                this.buf = args[1];
                this.cnt = args[2].toInt32();
                var info = mapsFds.get(this.fd);
                this.mapsInfo = info || null;
                this.needFake = !!info && !info.redirected;   // ★ 只对未重定向的 fd 伪造
                this.off = info ? info.offset : 0;
            },
            onLeave: function (retval) {
                var n = retval.toInt32();
                if (n <= 0 || generating) return;

                // ★ 主路径：fd 未重定向（文件不可写 / hook 前已打开），整块伪造
                if (this.needFake && fakeMapsContent.length > 0) {
                    var total = fakeMapsContent.length;
                    var bytes = [];
                    for (var i = 0; i < n; i++) {
                        bytes.push(fakeMapsContent.charCodeAt((this.off + i) % total) & 0xFF);
                    }
                    this.buf.writeByteArray(bytes);
                    this.mapsInfo.offset = this.off + n;
                    // 只在首次打，避免刷屏
                    if (this.off === 0) {
                        log("[read] 伪造 maps fd=", this.fd, "（重定向失败兜底）");
                    }
                    return;
                }

                // 重定向成功的 fd：让 clean_maps.txt 内容自然流过，什么都不做

                // 次路径：/task/ 路径按 fd 过滤
                if (taskFds.has(this.fd) && n <= 4096) {
                    try {
                        var content = this.buf.readCString(n);
                        if (content) {
                            var cleaned = content;
                            var hit = false;
                            keywords.forEach(function (k) {
                                if (cleaned.indexOf(k) !== -1) {
                                    cleaned = cleaned.split(k).join(fakeMap[k]);
                                    hit = true;
                                }
                            });
                            if (hit) {
                                var arr0 = [];
                                for (var j = 0; j < cleaned.length; j++) {
                                    arr0.push(cleaned.charCodeAt(j) & 0xFF);
                                }
                                this.buf.writeByteArray(arr0);
                                retval.replace(ptr(cleaned.length));
                                log("[read] 过滤 task:", cleaned.trim());
                                return;
                            }
                        }
                    } catch (e) {
                    }
                }

                // 兜底：只对「像 maps」的内容替换
                if (this.cnt >= 512) {
                    try {
                        var raw = this.buf.readUtf8String(n);
                        if (!raw) return;
                        if (safeMode && !looksLikeMaps(raw)) return;
                        contentPattern.lastIndex = 0;
                        if (!contentPattern.test(raw)) return;
                        contentPattern.lastIndex = 0;
                        var clean = raw.replace(contentPattern, function (m) {
                            return "x".repeat(m.length);
                        });
                        var arr = [];
                        for (var k = 0; k < clean.length; k++) {
                            arr.push(clean.charCodeAt(k) & 0xFF);
                        }
                        this.buf.writeByteArray(arr);
                        log("[read] 兜底替换:", n, "字节");
                    } catch (e) {
                    }
                }
            }
        });
    }

    // ========== 5. fgets ==========
    var fgets = Module.findExportByName("libc.so", "fgets");
    if (fgets) {
        Interceptor.attach(fgets, {
            onEnter: function (args) {
                this.buf = args[0];
            },
            onLeave: function (retval) {
                if (retval.isNull() || generating) return;
                try {
                    var line = this.buf.readCString();
                    if (!line) return;
                    if (safeMode && !looksLikeMapsLine(line)) return;
                    contentPattern.lastIndex = 0;
                    if (!contentPattern.test(line)) return;
                    contentPattern.lastIndex = 0;
                    var clean = line.replace(contentPattern, function (m) {
                        return "x".repeat(m.length);
                    });
                    var arr = [];
                    for (var k = 0; k < clean.length; k++) {
                        arr.push(clean.charCodeAt(k) & 0xFF);
                    }
                    this.buf.writeByteArray(arr);
                } catch (e) {
                }
            }
        });
    }

    // ========== 6. pthread_setname_np ==========
    var setname = Module.findExportByName("libc.so", "pthread_setname_np");
    if (setname) {
        Interceptor.attach(setname, {
            onEnter: function (args) {
                try {
                    var name = args[1].readCString();
                    if (!name) return;
                    keywords.forEach(function (k) {
                        if (name.indexOf(k) !== -1) {
                            var fake = name.split(k).join(fakeMap[k]);
                            log("[setname] 拦截:", name, "->", fake);
                            args[1].writeUtf8String(fake);
                        }
                    });
                } catch (e) {
                }
            }
        });
    }

    // ========== 7. DT_DEBUG + auxv 绕过 ==========
    (function bypassDtDebugAuxv() {
        var tBase = null, tEnd = null;

        function refreshTarget() {
            if (tBase !== null) return true;
            var m = Process.findModuleByName(soname);
            if (!m) return false;
            tBase = m.base;
            tEnd = m.base.add(m.size);
            log("[*] " + soname + " 已定位: " + tBase + " ~ " + tEnd);
            return true;
        }

        function isTargetAddr(p) {
            if (!refreshTarget()) return false;
            var a = ptr(p);
            return a.compare(tBase) >= 0 && a.compare(tEnd) < 0;
        }

        ["dlopen", "android_dlopen_ext"].forEach(function (name) {
            var fn = Module.findExportByName(null, name);
            if (!fn) return;
            Interceptor.attach(fn, {
                onEnter: function (args) {
                    try {
                        var p = args[0].readCString();
                        if (p && p.indexOf(soname) !== -1) this.want = true;
                    } catch (e) {
                    }
                },
                onLeave: function () {
                    if (this.want) refreshTarget();
                }
            });
        });

        // ★ 不再 hook getauxval。
        //   新版 auxv_state() 是纯内存校验，真实 auxv 天然返回 AUXV_OK(1)，
        //   对它返回 0 会落进 AUXV_UNREAD 豁免区：
        //     - 内部得分不变（OK 和 UNREAD 都不记分）
        //     - 对外 detect_auxv_hook() 从 1 变成 0（异常），反而暴露
        //   因此 auxv 这一路保持"不干预"，让检测看到真实的 OK。
        //   检测②（DT_DEBUG）仍靠 dl_iterate_phdr 封堵，
        //   不受此改动影响。

        var dl_iterate = Module.findExportByName("libc.so", "dl_iterate_phdr")
            || Module.findExportByName(null, "dl_iterate_phdr");
        if (dl_iterate) {
            var stub = new NativeCallback(function () {
                    return 0;
                },
                'int', ['pointer', 'size_t', 'pointer']);
            Interceptor.attach(dl_iterate, {
                onEnter: function (args) {
                    if (!refreshTarget()) return;
                    if (isTargetAddr(args[0])) {
                        log("[dl_iterate_phdr] 拦截 " + soname + " 的 callback");
                        args[0] = stub;
                    }
                }
            });
        }

        log("[*] bypassDtDebugAuxv 安装完成（auxv 不干预，dt_debug 靠 dl_iterate 封堵）");
    })();

    log("[*] bypassAll 安装完成 (safeMode=" + safeMode + ")");


        // ========== 8. 匿名可执行映射命名绕过（fuso_anon_exec / fuso_trampoline） ==========
    (function bypassAnonExec() {
        var prctlAddr = Module.findExportByName("libc.so", "prctl");
        if (!prctlAddr) {
            log("[!] prctl 未找到，跳过匿名映射命名");
            return;
        }

        // PR_SET_VMA = 0x53564d41, PR_SET_VMA_ANON_NAME = 0
        var PR_SET_VMA = 0x53564d41;
        var PR_SET_VMA_ANON_NAME = 0;
        var PROT_EXEC = 4;
        var MAP_FAILED = ptr("-1");

        // ★ 防递归：在 hook 内部调用 prctl 会再次进入 onEnter
        var inNameCall = false;

        // ★ 命名模板：模仿 ART 的 "jit-code-cache"，加随机后缀看起来像正常的运行时缓存
        function makeName() {
            var hex = Math.floor(Math.random() * 0xffff).toString(16);
            while (hex.length < 4) hex = "0" + hex;
            return "anon:jit-code-cache-" + hex;
        }

        // ★ 名称必须持久有效：prctl 可能只保存指针而不拷贝内容
        //   每次命名分配一块持久内存，避免被 GC 回收导致 maps 里名字消失
        var nameStore = [];

        function setVmaName(addr, size) {
            if (inNameCall) return;              // 防递归
            inNameCall = true;
            try {
                var namePtr = Memory.allocUtf8String(makeName());
                nameStore.push(namePtr);          // 保持引用，防止回收
                // prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, addr, size, name)
                new NativeFunction(prctlAddr, 'int', 'int', 'uint64', 'uint64', 'uint64', 'pointer')(
                    PR_SET_VMA, PR_SET_VMA_ANON_NAME,
                    addr.toUInt32 ? addr : ptr(addr),
                    ptr(size), namePtr
                );
            } catch (e) {
                // 忽略：某些内核版本可能不支持，不影响后续 hook
            } finally {
                inNameCall = false;
            }
        }

        // Hook mmap：可执行映射返回后立即补名字
        var mmapAddr = Module.findExportByName("libc.so", "mmap");
        if (mmapAddr) {
            Interceptor.attach(mmapAddr, {
                onEnter: function (args) {
                    this.len = args[1].toUInt32();
                    this.prot = args[2].toInt32();
                },
                onLeave: function (retval) {
                    if (this.prot & PROT_EXEC && !retval.equals(MAP_FAILED)) {
                        setVmaName(retval, this.len);
                        log("[anon-name] mmap 可执行映射已命名:", retval, "len=", this.len);
                    }
                }
            });
        }

        // Hook mprotect：已有匿名映射被加上 PROT_EXEC 时补名字
        //   （Frida 的 trampoline 有时是先 mmap RW、再 mprotect 加执行权限）
        var mprotectAddr = Module.findExportByName("libc.so", "mprotect");
        if (mprotectAddr) {
            Interceptor.attach(mprotectAddr, {
                onEnter: function (args) {
                    this.addr = args[0];
                    this.len = args[1].toUInt32();
                    this.prot = args[2].toInt32();
                },
                onLeave: function (retval) {
                    if (this.prot & PROT_EXEC && retval.toInt32() === 0) {
                        setVmaName(this.addr, this.len);
                        log("[anon-name] mprotect 可执行映射已命名:", this.addr, "len=", this.len);
                    }
                }
            });
        }

        log("[*] bypassAnonExec 安装完成（mmap/mprotect → prctl 命名）");
    })();
}

bypassAll(true, "libmist.so");