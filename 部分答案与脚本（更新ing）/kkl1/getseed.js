function Bytetohex(input){
    let hex='';
    for(let i=0;i<input.length;i++){
        hex+=('0'+(input[i]&0xff).toString(16)).slice(-2);
    }
    return hex;
}
function getSeed(){
    Java.perform(function () {
        var clazz = Java.use("com.fatdog.reverse.Kkl1Native")
        var result = clazz.nativeSeed();
        console.log(Bytetohex(result));
    })
}
//输出：93d38e677ea86026ee418eb09b8a9bb5