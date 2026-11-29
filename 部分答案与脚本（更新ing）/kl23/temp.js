/* ============================================================
 * Frida 检测绕过整合版
 * 合并：maps 重定向 + task 过滤 + DT_DEBUG/auxv 绕过
 * ============================================================ */
function bypassAll(verbose, soname) {
    if (verbose === undefined) verbose = false;
    if (soname === undefined) soname = "libsun.so";
    var log = verbose ? console.log.bind(console) : function () {};

    // ---------- 关键词表（等长替换） ----------
    var fakeMap = {
        "gmain":       "jmain",
        "gdbus":       "jdbus",
        "gum-js-loop": "jum-js-loo",
        "pool-frida":  "pool-fridb",
        "frida":       "fridb",
        "gadget":      "jadget"
    };
    var keywords = Object.keys(fakeMap);

    // 内容层过滤（覆盖 detect_maps_hex / fgets / 兜底所有读取路径）
    var badPattern = /frida|gadget|gum-js-loop|pool-frida|gmain|gdbus|linjector|re\.frida\.server|frida-agent/i;

    // ---------- 全局状态 ----------
    var fakemaps = null;
    var fakeMapsContent = "";
    var mapsFds = new Set();
    var taskFds = new Map();
    var generating = false;
    var hookedAddrs = new Set();

    // ---------- 路径准备：优先私有目录，失败用 tmp 兜底 ----------
    try {
        var ctx = Java.use('android.app.ActivityThread')
            .currentApplication().getApplicationContext();
        fakemaps = ctx.getFilesDir().getAbsolutePath() + "/clean_maps.txt";
    } catch (e) {
        fakemaps = "/data/local/tmp/clean_maps.txt";
        log("[!] 拿不到 Context，使用兜底路径:", fakemaps);
    }

    // ========== 1. 实时生成干净 maps（带重入锁） ==========
    function regenerateMaps() {
        if (generating) return fakeMapsContent;
        generating = true;
        try {
            var real = File.readAllText('/proc/self/maps');
            var clean = real.split('\n').filter(function (l) {
                return !badPattern.test(l);
            }).join('\n');
            fakeMapsContent = clean;
            try {
                var f = new File(fakemaps, 'w');
                f.write(clean);
                f.close();
            } catch (e) {
                log("[!] 写文件失败（内存快照仍有效）:", e);
            }
            log("刷新干净 maps:", clean.length, "字节 ->", fakemaps);
        } catch (e) {
            log("regenerateMaps 失败:", e);
        } finally {
            generating = false;
        }
        return fakeMapsContent;
    }
    regenerateMaps();

    // Context 晚到时切私有目录
    (function switchDir() {
        if (fakemaps.indexOf("/data/user") === 0) return;
        var waited = 0;
        var t = setInterval(function () {
            try {
                var app = Java.use('android.app.ActivityThread').currentApplication();
                if (app !== null) {
                    fakemaps = app.getApplicationContext()
                        .getFilesDir().getAbsolutePath() + "/clean_maps.txt";
                    clearInterval(t);
                    log("切到私有目录:", fakemaps);
                    regenerateMaps();
                }
            } catch (e) {}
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
                    if (sa.readU16() === 2) {
                        var pbe = sa.add(2).readU16();
                        var port = ((pbe & 0xFF) << 8) | ((pbe >> 8) & 0xFF);
                        if (port === 27042 || port === 27043) {
                            log("[connect] 拦截端口:", port);
                            this.block = true;
                        }
                    }
                } catch (e) {}
            },
            onLeave: function (retval) {
                if (this.block) retval.replace(ptr(-1));
            }
        });
    }

    // ========== 3. open 系列统一处理 ==========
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
                try { this.path = args[pathIdx].readCString(); }
                catch (e) { this.path = null; }
                this.isMaps = isMapsPath(this.path);

                if (this.isMaps && !generating) {
                    regenerateMaps();
                    log("[redirect] " + this.path + " -> " + fakemaps + " via " + name);
                    args[pathIdx] = Memory.allocUtf8String(fakemaps);
                }
            },
            onLeave: function (retval) {
                var fd = retval.toInt32();
                if (fd <= 0) return;
                if (this.isMaps && !generating) {
                    mapsFds.add(fd);
                    log("[open] 记录 maps fd=", fd, "via", name);
                }
                if (this.path && this.path.indexOf("/task/") !== -1) {
                    taskFds.set(fd, this.path);
                }
            }
        });
    }

    hookOpen(Module.findExportByName("libc.so", "__open_2"),   0, "__open_2");
    hookOpen(Module.findExportByName("libc.so", "__openat_2"), 1, "__openat_2");
    hookOpen(Module.findExportByName("libc.so", "open"),       0, "open");
    hookOpen(Module.findExportByName("libc.so", "open64"),     0, "open64");
    hookOpen(Module.findExportByName("libc.so", "openat"),     1, "openat");
    hookOpen(Module.findExportByName("libc.so", "openat64"),   1, "openat64");

    // ========== 4. read：按 fd 认路 + 等长兜底 ==========
    var read = Module.findExportByName("libc.so", "read");
    if (read) {
        Interceptor.attach(read, {
            onEnter: function (args) {
                this.fd = args[0].toInt32();
                this.buf = args[1];
                this.cnt = args[2].toInt32();
                this.isMaps = mapsFds.has(this.fd);
            },
            onLeave: function (retval) {
                var n = retval.toInt32();
                if (n <= 0 || generating) return;

                // 主路径：已知 maps fd，整块伪造
                if (this.isMaps && fakeMapsContent.length > 0) {
                    var total = fakeMapsContent.length;
                    var bytes = [];
                    for (var i = 0; i < n; i++) {
                        bytes.push(fakeMapsContent.charCodeAt(i % total) & 0xFF);
                    }
                    this.buf.writeByteArray(bytes);
                    log("[read] 伪造 maps:", n, "字节 fd=", this.fd);
                    return;
                }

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
                    } catch (e) {}
                }

                // 兜底：hook 前已打开的 fd，按内容匹配
                if (this.cnt >= 512) {
                    try {
                        var raw = this.buf.readUtf8String(n);
                        if (!raw) return;
                        badPattern.lastIndex = 0;
                        if (!badPattern.test(raw)) return;
                        badPattern.lastIndex = 0;
                        var clean = raw.replace(badPattern, function (m) {
                            return "x".repeat(m.length);
                        });
                        var arr = [];
                        for (var k = 0; k < clean.length; k++) {
                            arr.push(clean.charCodeAt(k) & 0xFF);
                        }
                        this.buf.writeByteArray(arr);
                        log("[read] 兜底替换:", n, "字节");
                    } catch (e) {}
                }
            }
        });
    }

    // ========== 5. fgets ==========
    var fgets = Module.findExportByName("libc.so", "fgets");
    if (fgets) {
        Interceptor.attach(fgets, {
            onEnter: function (args) { this.buf = args[0]; },
            onLeave: function (retval) {
                if (retval.isNull() || generating) return;
                try {
                    var line = this.buf.readCString();
                    if (!line) return;
                    badPattern.lastIndex = 0;
                    if (!badPattern.test(line)) return;
                    badPattern.lastIndex = 0;
                    var clean = line.replace(badPattern, function (m) {
                        return "x".repeat(m.length);
                    });
                    var arr = [];
                    for (var k = 0; k < clean.length; k++) {
                        arr.push(clean.charCodeAt(k) & 0xFF);
                    }
                    this.buf.writeByteArray(arr);
                } catch (e) {}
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
                } catch (e) {}
            }
        });
    }

    // ============================================================
    // 7. DT_DEBUG + auxv 绕过（原第二个脚本的 bypassDtDebugAuxv）
    //    修复：getauxval 从 libc 取（原脚本误从目标 so 取）；
    //          dl_iterate_phdr 同理；
    //          dlopen 匹配改用 soname 前缀。
    // ============================================================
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

        // dlopen 通知（可选优化，减少每次 findModuleByName）
        ["dlopen", "android_dlopen_ext"].forEach(function (name) {
            var fn = Module.findExportByName(null, name);
            if (!fn) return;
            Interceptor.attach(fn, {
                onEnter: function (args) {
                    try {
                        var p = args[0].readCString();
                        if (p && p.indexOf(soname) !== -1) this.want = true;
                    } catch (e) {}
                },
                onLeave: function () { if (this.want) refreshTarget(); }
            });
        });

        // getauxval 是 libc 导出，必须从 libc.so 找
        var AT_PHDR = 3;
        var getauxval = Module.findExportByName("libc.so", "getauxval")
                     || Module.findExportByName(null, "getauxval");
        if (!getauxval) {
            log("[!] getauxval 未找到，跳过 DT_DEBUG/auxv 绕过");
            return;
        }

        Interceptor.attach(getauxval, {
            onEnter: function (args) {
                this.type = args[0].toInt32();
                this.block = false;
                if (this.type !== AT_PHDR) return;
                if (!refreshTarget()) return;

                try {
                    var bt = Thread.backtrace(this.context, Backtracer.ACCURATE);
                    for (var i = 0; i < bt.length && i < 12; i++) {
                        if (isTargetAddr(bt[i])) {
                            this.block = true;
                            log("[getauxval] AT_PHDR 调用者来自 " + soname + " (frame " + i + ")");
                            break;
                        }
                    }
                } catch (e) {
                    log("[getauxval] backtrace 失败，退化为无条件拦截: " + e);
                    this.block = true;
                }
            },
            onLeave: function (retval) {
                if (this.block) retval.replace(ptr(0));
            }
        });

        // dl_iterate_phdr 也是 libc 导出
        var dl_iterate = Module.findExportByName("libc.so", "dl_iterate_phdr")
                      || Module.findExportByName(null, "dl_iterate_phdr");
        if (dl_iterate) {
            var stub = new NativeCallback(function () { return 0; },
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

        log("[*] bypassDtDebugAuxv 安装完成（等待 " + soname + " 加载）");
    })();

    log("[*] bypassAll 安装完成");
}

bypassAll(true, "libsun.so");