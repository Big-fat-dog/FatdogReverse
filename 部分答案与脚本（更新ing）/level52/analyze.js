function Enc_key() {
    var baseAddr = Module.findBaseAddress('libcobra.so');
    var funcAddr = baseAddr.add(0x2AEC)
    Interceptor.attach(funcAddr, {
        onEnter: function (args) {
            console.log("Find key!")
        },
        onLeave: function (retval) {
            console.log(hexdump(retval));
        },
    })
}

Enc_key();

/*
72bfbe7578  46 61 74 64 6f 67 5f 73 6e 6f 77 5f 46 61 74 64  Fatdog_snow_Fatd
72bfbe7588  6f 67 5f 73 6e 6f 77 5f 6b 65 79 21 46 61 74 64  og_snow_key!Fatd
72bfbe7598  6f 67 5f 73 6e 6f 77 5f 72 63 34 5f 01 00 00 00  og_snow_rc4_....
 */


function trim() {
    Java.perform(function () {
        var j2 = Java.use("j2");
        var obj = j2.$new(24083);
        var ret = obj.trim(746492326)
        var bytes = Java.array('byte', ret);
        console.log(JSON.stringify(bytes));
        var hex = '';
        for (var i = 0; i < bytes.length; i++) {
            var b = bytes[i] & 0xff;   // Java byte 是有符号的，转无符号
            hex += ('0' + b.toString(16)).slice(-2);
        }
        console.log(hex);
    })
}

trim()
//[115,109,52,95]
// 736d345f


function sign_key() {
    var baseAddr = Module.findBaseAddress('libcobra.so');
    var funcAddr = baseAddr.add(0x2C40)
    Interceptor.attach(funcAddr, {
        onEnter: function (args) {
            console.log("Find key!")
        },
        onLeave: function (retval) {
            console.log(hexdump(retval));
        },
    })
}
sign_key();
