function getkey() {
    var base = Module.findBaseAddress("libviper.so");
    Interceptor.attach(base.add(0x3D04), {
        onEnter: function (args) {
            this.out = args[1];   // 保存 a2（384 字节输出缓冲区）
        },
        onLeave: function (retval) {
            console.log("[sub_3D04] rk 384 bytes:");
            console.log(hexdump(this.out, {length: 384}));
        }
    });
    console.log("\n");
    Interceptor.attach(base.add(0x3410), {
        onEnter: function (args) {
            this.out = args[0];   // 保存 a1（16 字节密钥输出缓冲区）
        },
        onLeave: function (retval) {
            console.log("[sub_3410] key 16 bytes:");
            console.log(hexdump(this.out, {length: 16}));
        }
    });
}