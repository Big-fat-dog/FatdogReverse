/* ============================================================
 * Frida 检测绕过整合版 v3
 * 备份原始入口：直接读 → /proc/self/mem → 磁盘 libc.so ELF
 * ============================================================ */
function bypassAll(verbose, soname, safeMode) {
    if (verbose === undefined) verbose = false;
    if (soname === undefined) soname = "libsun.so";
    if (safeMode === undefined) safeMode = true;
    var log = verbose ? console.log.bind(console) : function () {};

    var PROTECTED = ["open", "openat", "read", "connect", "clock_gettime",
                     "__open_2", "__openat_2"];
    var libcOriginals = new Map();
    var hookRegistry = [];
    var dirty = new Set();
    var reinstallTimer = null;
    var REINSTALL_DELAY = 300;
    var rescanAnon = null;

    // ---- libc 原始函数绑定（用于 pread 磁盘文件） ----
    var _openSym  = Module.findExportByName("libc.so", "open")
                 || Module.findExportByName(null, "open");
    var _preadSym = Module.findExportByName("libc.so", "pread64")
                 || Module.findExportByName("libc.so", "pread")
                 || Module.findExportByName(null, "pread64")
                 || Module.findExportByName(null, "pread");
    var _closeSym = Module.findExportByName("libc.so", "close")
                 || Module.findExportByName(null, "close");
    var _openFn  = _openSym  ? new NativeFunction(_openSym,  'int',  ['pointer', 'int']) : null;
    var _preadFn = _preadSym ? new NativeFunction(_preadSym, 'long', ['int', 'pointer', 'size_t', 'long']) : null;
    var _closeFn = _closeSym ? new NativeFunction(_closeSym, 'int',  ['int']) : null;
    var _memFd = -1;
    var _memBroken = false;

    function openMem() {
        if (_memBroken || !_openFn) return -1;
        if (_memFd >= 0) return _memFd;
        try {
            _memFd = _openFn(Memory.allocUtf8String('/proc/self/mem'), 0);
            if (_memFd < 0) {
                log("[mem] /proc/self/mem open 失败（SELinux/权限）");
                _memBroken = true;
            } else {
                log("[mem] /proc/self/mem fd=" + _memFd);
            }
        } catch (e) {
            log("[mem] open 异常: " + e);
            _memBroken = true;
            _memFd = -1;
        }
        return _memFd;
    }

    function ptrToNum(p) { return parseInt(p.toString(), 16); }

    // ★ 从磁盘 libc.so ELF 的 PT_LOAD 读出原始入口字节
    function readFromDiskLibc(name, addr, size) {
        if (!addr || !_openFn || !_preadFn || !_closeFn) return null;
        var mod;
        try { mod = Process.findModuleByAddress(addr); } catch (e) { return null; }
        if (!mod || !mod.path) return null;
        if (mod.path.indexOf("libc.so") === -1) {
            log("[disk] " + name + " 不属于 libc: " + mod.path);
            return null;
        }
        var diskRel = ptrToNum(ptr(addr).sub(mod.base));
        var fd = _openFn(Memory.allocUtf8String(mod.path), 0);
        if (fd < 0) { log("[disk] open " + mod.path + " 失败"); return null; }
        try {
            var eh = Memory.alloc(64);
            if (Number(_preadFn(fd, eh, 64, 0)) !== 64) return null;
            if (eh.readU8() !== 0x7f) return null;
            var is64 = eh.add(4).readU8() === 2;
            var phoff, phentsize, phnum;
            if (is64) {
                phoff     = ptrToNum(eh.add(32).readPointer());
                phentsize = eh.add(54).readU16();
                phnum     = eh.add(56).readU16();
            } else {
                phoff     = eh.add(28).readU32();
                phentsize = eh.add(42).readU16();
                phnum     = eh.add(44).readU16();
            }
            if (!phoff || !phentsize || !phnum || phnum > 256) return null;
            for (var i = 0; i < phnum; i++) {
                var ph = Memory.alloc(phentsize);
                if (Number(_preadFn(fd, ph, phentsize, phoff + i * phentsize)) !== phentsize) return null;
                if (ph.readU32() !== 1) continue;   // PT_LOAD
                var off, vaddr, filesz;
                if (is64) {
                    off    = ptrToNum(ph.add(8).readPointer());
                    vaddr  = ptrToNum(ph.add(16).readPointer());
                    filesz = ptrToNum(ph.add(32).readPointer());
                } else {
                    off    = ph.add(4).readU32();
                    vaddr  = ph.add(8).readU32();
                    filesz = ph.add(16).readU32();
                }
                if (diskRel >= vaddr && diskRel + size <= vaddr + filesz) {
                    var buf = Memory.alloc(size);
                    if (Number(_preadFn(fd, buf, size, off + (diskRel - vaddr))) !== size) return null;
                    log("[disk] " + name + " rel=0x" + diskRel.toString(16)
                        + " -> 文件偏移 0x" + (off + (diskRel - vaddr)).toString(16));
                    return buf.readByteArray(size);
                }
            }
            log("[disk] " + name + " rel=0x" + diskRel.toString(16) + " 未命中 PT_LOAD");
            return null;
        } finally {
            _closeFn(fd);
        }
    }

    // 三重 fallback
    function safeReadEntry(name, addr, size) {
        // 1. 直接读（--xp 会失败）
        try {
            var b = addr.readByteArray(size);
            log("[orig] " + name + " 直接读成功");
            return b;
        } catch (e) {}
        // 2. /proc/self/mem（多数 Android 10+ 会失败）
        var fd = openMem();
        if (fd >= 0) {
            try {
                var buf = Memory.alloc(size);
                var n = _preadFn(fd, buf, size, ptrToNum(addr));
                if (Number(n) === size) {
                    log("[orig] " + name + " /proc/self/mem 读成功");
                    return buf.readByteArray(size);
                }
                log("[orig] " + name + " /proc/self/mem pread=" + n);
            } catch (e) {
                log("[orig] " + name + " pread 异常: " + e);
            }
        }
        // 3. 磁盘 ELF（必然可用的兜底）
        var b2 = readFromDiskLibc(name, addr, size);
        if (b2) {
            log("[orig] " + name + " 磁盘 ELF 读成功");
            return b2;
        }
        return null;
    }

    function safeWrite(addr, bytes) {
        try { addr.writeByteArray(bytes); return true; } catch (e) {}
        try {
            var pageSize = Process.pageSize;
            var startN = ptrToNum(addr);
            var len = bytes.byteLength;
            var pageStart = startN - (startN % pageSize);
            var pageEnd = Math.ceil((startN + len) / pageSize) * pageSize;
            Memory.protect(ptr(pageStart), pageEnd - pageStart, 'rwx');
            addr.writeByteArray(bytes);
            Memory.protect(ptr(pageStart), pageEnd - pageStart, 'r-x');
            return true;
        } catch (e) {
            log("[safeWrite] " + addr + " 失败: " + e);
            return false;
        }
    }

    (function saveOriginals() {
        openMem();   // hook 之前先开 /proc/self/mem
        PROTECTED.forEach(function (name) {
            var addr = Module.findExportByName("libc.so", name)
                    || Module.findExportByName(null, name);
            if (!addr) { log("[orig] " + name + " 未找到"); return; }
            var bytes = safeReadEntry(name, addr, 16);
            if (!bytes) { log("[orig] " + name + " @" + addr + " 全部路径失败"); return; }
            libcOriginals.set(name, { addr: addr, bytes: bytes });
            log("[orig] " + name + " @" + addr + " 已备份 16 字节");
        });
    })();

    function regHook(target, callbacks) {
        for (var i = 0; i < hookRegistry.length; i++)
            if (hookRegistry[i].target.equals(target)) return hookRegistry[i];
        var entry = { target: target, callbacks: callbacks, listener: null };
        entry.listener = Interceptor.attach(target, callbacks);
        hookRegistry.push(entry);
        return entry;
    }

    function scheduleReinstall() {
        if (reinstallTimer) clearTimeout(reinstallTimer);
        reinstallTimer = setTimeout(function () {
            reinstallTimer = null;
            if (dirty.size === 0) return;
            log("[reinstall] 重装 " + dirty.size + " 个被恢复的 hook");
            hookRegistry.forEach(function (e) {
                var need = false;
                dirty.forEach(function (fname) {
                    var o = libcOriginals.get(fname);
                    if (o && e.target.equals(o.addr)) need = true;
                });
                if (!need) return;
                try { e.listener.detach(); } catch (err) {}
                try { e.listener = Interceptor.attach(e.target, e.callbacks); }
                catch (err) { log("[reinstall] 失败:", err); }
            });
            dirty.clear();
            if (rescanAnon) {
                try { rescanAnon(); } catch (e) {}
            }
        }, REINSTALL_DELAY);
    }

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
    var mapsFds = new Map();
    var taskFds = new Map();
    var generating = false;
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
            }
            lastGenTs = Date.now();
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
                    regenerateMaps(true);
                }
            } catch (e) {}
            waited += 200;
            if (waited >= 5000) clearInterval(t);
        }, 200);
    })();

    // ========== 2. 端口拦截 ==========
    var connect = Module.findExportByName("libc.so", "connect");
    if (connect) {
        regHook(connect, {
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
                } catch (e) {}
            },
            onLeave: function (retval) {
                if (this.block) retval.replace(ptr(-1));
            }
        });
    }

    // ========== 3. open 系列 ==========
     function isMapsPath(p) {
        if (!p) return false;
        // 覆盖 /proc/self/maps、/proc/<pid>/maps、
        // /proc/self/task/<tid>/maps、/proc/<pid>/task/<tid>/maps
        return /^\/proc\/(?:self|thread-self|\d+)\/(?:task\/\d+\/)?maps$/.test(p);
    }

    function hookOpen(addr, pathIdx, name) {
        if (!addr) return;
        regHook(addr, {
            onEnter: function (args) {
                try { this.path = args[pathIdx].readCString(); }
                catch (e) { this.path = null; }
                this.isMaps = isMapsPath(this.path);
                this.redirected = false;
                if (this.isMaps && !generating) {
                    regenerateMaps(false);
                    if (fakemapsWritable) {
                        args[pathIdx] = getFakemapsPtr();
                        this.redirected = true;
                    }
                }
            },
            onLeave: function (retval) {
                var fd = retval.toInt32();
                if (fd <= 0) return;
                if (this.isMaps && !generating) {
                    mapsFds.set(fd, { redirected: this.redirected, offset: 0 });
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
    hookOpen(Module.findExportByName("libc.so", "__openat"),   1, "__openat");
    hookOpen(Module.findExportByName("libc.so", "__openat64"), 1, "__openat64");
    hookOpen(Module.findExportByName("libc.so", "__open"),     0, "__open");

    // ========== 4. read ==========
    var read = Module.findExportByName("libc.so", "read");
    if (read) {
        regHook(read, {
            onEnter: function (args) {
                this.fd = args[0].toInt32();
                this.buf = args[1];
                this.cnt = args[2].toInt32();
                var info = mapsFds.get(this.fd);
                this.mapsInfo = info || null;
                this.needFake = !!info && !info.redirected;
                this.off = info ? info.offset : 0;
            },
            onLeave: function (retval) {
                var n = retval.toInt32();
                if (n <= 0 || generating) return;
                if (this.needFake && fakeMapsContent.length > 0) {
                    var total = fakeMapsContent.length;
                    var bytes = [];
                    for (var i = 0; i < n; i++)
                        bytes.push(fakeMapsContent.charCodeAt((this.off + i) % total) & 0xFF);
                    this.buf.writeByteArray(bytes);
                    this.mapsInfo.offset = this.off + n;
                    return;
                }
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
                                for (var j = 0; j < cleaned.length; j++)
                                    arr0.push(cleaned.charCodeAt(j) & 0xFF);
                                this.buf.writeByteArray(arr0);
                                retval.replace(ptr(cleaned.length));
                                return;
                            }
                        }
                    } catch (e) {}
                }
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
                    } catch (e) {}
                }
            }
        });
    }

    // ========== 5. fgets ==========
        var fgets = Module.findExportByName("libc.so", "fgets");
    if (fgets) {
        regHook(fgets, {
            onEnter: function (args) { this.buf = args[0]; },
            onLeave: function (retval) {
                if (retval.isNull() || generating) return;
                try {
                    var line = this.buf.readCString();
                    if (!line) return;
                    // 行内硬判断，不再依赖共享正则的 lastIndex
                    if (!/(frida|gadget|gum-js-loop|pool-frida|gmain|gdbus|linjector|re\.frida\.server)/i.test(line)) return;
                    var clean = line.replace(
                        /(frida|gadget|gum-js-loop|pool-frida|gmain|gdbus|linjector|re\.frida\.server)/gi,
                        function (m) { return "x".repeat(m.length); }
                    );
                    var arr = [];
                    for (var k = 0; k < clean.length; k++)
                        arr.push(clean.charCodeAt(k) & 0xFF);
                    this.buf.writeByteArray(arr);
                    log("[fgets] 替换 maps 行:", line.trim());
                } catch (e) {}
            }
        });
    }

    // ========== 6. pthread_setname_np ==========
    var setname = Module.findExportByName("libc.so", "pthread_setname_np");
    if (setname) {
        regHook(setname, {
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

    // ========== 7. DT_DEBUG + auxv ==========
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
            regHook(fn, {
                onEnter: function (args) {
                    try {
                        var p = args[0].readCString();
                        if (p && p.indexOf(soname) !== -1) this.want = true;
                    } catch (e) {}
                },
                onLeave: function () { if (this.want) refreshTarget(); }
            });
        });
        var dl_iterate = Module.findExportByName("libc.so", "dl_iterate_phdr")
            || Module.findExportByName(null, "dl_iterate_phdr");
        if (dl_iterate) {
            var stub = new NativeCallback(function () { return 0; },
                'int', ['pointer', 'size_t', 'pointer']);
            regHook(dl_iterate, {
                onEnter: function (args) {
                    if (!refreshTarget()) return;
                    if (isTargetAddr(args[0])) {
                        log("[dl_iterate_phdr] 拦截 " + soname + " 的 callback");
                        args[0] = stub;
                    }
                }
            });
        }
        log("[*] bypassDtDebugAuxv 安装完成（auxv 不干预）");
    })();

        // ========== 8. dlsym 保护 ==========
    (function protectDlsymForPrologue() {
        var dlsymAddr = Module.findExportByName("libc.so", "dlsym")
                     || Module.findExportByName(null, "dlsym");
        if (!dlsymAddr) {
            log("[!] dlsym 未找到，跳过 ⑥ 保护");
            return;
        }

        // ★ 新增：frida/gum 导出符号黑名单（前缀匹配）
        // 正常 app 不会有这些符号，dlsym 返回 NULL 是正确行为
        var FRIDA_SYM_RE = /^(frida_|_frida_|gum_)/;

        var tBase = null, tEnd = null;
        function refreshTarget() {
            if (tBase !== null) return true;
            var m = Process.findModuleByName(soname);
            if (!m) return false;
            tBase = m.base;
            tEnd = m.base.add(m.size);
            return true;
        }

        regHook(dlsymAddr, {
            onEnter: function (args) {
                try { this.symName = args[1].readCString(); }
                catch (e) { this.symName = null; }
                this.caller = this.returnAddress;
            },
            onLeave: function (retval) {
                if (!this.symName) return;

                // ★ 优先：frida 符号一律 NULL（匹配 detect_frida_version 第一段）
                if (FRIDA_SYM_RE.test(this.symName)) {
                    if (!retval.isNull()) {
                        log("[dlsym] 拦截 frida 符号 " +
                            this.symName + " -> NULL");
                        retval.replace(ptr(0));
                    }
                    return;
                }

                // 以下为原有 libc 入口恢复逻辑
                if (PROTECTED.indexOf(this.symName) === -1) return;
                if (!refreshTarget()) return;
                if (!(this.caller.compare(tBase) >= 0 &&
                      this.caller.compare(tEnd) < 0)) return;

                var info = libcOriginals.get(this.symName);
                if (!info) {
                    log("[dlsym] " + this.symName + " 无原始备份，退回 NULL");
                    retval.replace(ptr(0));
                    return;
                }
                if (!safeWrite(info.addr, info.bytes)) {
                    log("[dlsym] " + this.symName + " safeWrite 失败，退回 NULL");
                    retval.replace(ptr(0));
                    return;
                }
                dirty.add(this.symName);
                scheduleReinstall();
                log("[dlsym] 恢复 " + this.symName + " 入口，延迟重装");
            }
        });

        log("[*] protectDlsymForPrologue 安装完成（frida 符号 NULL + libc 恢复字节）");
    })();

    // ========== 9. 匿名可执行映射命名 ==========
    (function bypassAnonExec() {
        var prctlAddr = Module.findExportByName("libc.so", "prctl");
        if (!prctlAddr) {
            log("[!] prctl 未找到，跳过匿名映射命名");
            return;
        }
        var PR_SET_VMA = 0x53564d41;
        var PR_SET_VMA_ANON_NAME = 0;
        var PROT_EXEC = 4;
        var inNameCall = false;
        var nameStore = [];

        function makeName() {
            var hex = Math.floor(Math.random() * 0xffff).toString(16);
            while (hex.length < 4) hex = "0" + hex;
            return "anon:jit-code-cache-" + hex;
        }
        var prctlFn = new NativeFunction(prctlAddr, 'int',
            ['int', 'pointer', 'pointer', 'pointer', 'pointer']);

        function setVmaName(addr, size) {
            if (inNameCall) return false;
            inNameCall = true;
            try {
                var namePtr = Memory.allocUtf8String(makeName());
                nameStore.push(namePtr);
                var r = prctlFn(PR_SET_VMA, ptr(PR_SET_VMA_ANON_NAME),
                                ptr(addr), ptr(size), namePtr);
                return r === 0;
            } catch (e) { return false; }
            finally { inNameCall = false; }
        }

        function scanAndName() {
            var saved = generating;
            generating = true;
            var maps = "";
            try { maps = File.readAllText('/proc/self/maps'); }
            catch (e) { log("[anon-name] 读真实 maps 失败:", e); }
            finally { generating = saved; }
            if (!maps) return;
            var named = 0, seen = 0;
            maps.split('\n').forEach(function (line) {
                var m = line.match(/^([0-9a-f]+)-([0-9a-f]+)\s+([rwx-]{3}[ps])\s+[0-9a-f]+\s+\S+\s+\d+\s*(.*)$/);
                if (!m) return;
                if (m[3].indexOf('x') === -1) return;
                seen++;
                if (m[4] && m[4].length > 0) return;
                var start = parseInt(m[1], 16);
                var end = parseInt(m[2], 16);
                if (end <= start) return;
                if (setVmaName(start, end - start)) {
                    named++;
                    log("[anon-name] 命名无名段:", m[1], "-", m[2], "size=", end - start);
                }
            });
            log("[anon-name] 扫描完成：可执行段", seen, "个，命名", named, "个");
        }

        rescanAnon = scanAndName;

        ["mmap", "mmap64"].forEach(function (name) {
            var addr = Module.findExportByName("libc.so", name);
            if (!addr) return;
            regHook(addr, {
                onEnter: function (args) {
                    this.len = args[1].toUInt32();
                    this.prot = args[2].toInt32();
                },
                onLeave: function (retval) {
                    if ((this.prot & PROT_EXEC) && retval.toInt32() !== -1) {
                        if (setVmaName(retval, this.len))
                            log("[anon-name] mmap 命名:", retval, "len=", this.len, "via", name);
                    }
                }
            });
        });

        var mprotectAddr = Module.findExportByName("libc.so", "mprotect");
        if (mprotectAddr) {
            regHook(mprotectAddr, {
                onEnter: function (args) {
                    this.addr = args[0];
                    this.len = args[1].toUInt32();
                    this.prot = args[2].toInt32();
                },
                onLeave: function (retval) {
                    if ((this.prot & PROT_EXEC) && retval.toInt32() === 0) {
                        if (setVmaName(this.addr, this.len))
                            log("[anon-name] mprotect 命名:", this.addr, "len=", this.len);
                    }
                }
            });
        }

        scanAndName();
        log("[*] bypassAnonExec 安装完成（scan + mmap/mprotect 兜底）");
    })();

    log("[*] bypassAll 安装完成 (safeMode=" + safeMode + ")");
}

bypassAll(true, "libdusk.so");