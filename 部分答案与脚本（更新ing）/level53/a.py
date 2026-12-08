# -*- coding: utf-8 -*-
from FatdogReverse.level53.test  import sub_4350_encrypt
from FatdogReverse.level53.test2 import encrypt_page
from FatdogReverse.level53.test3 import sign_page

page, ts = 1, 1796525445
raw = f"page={page}&ts={ts}"

cap_enc  = "7073fdc567764381bd0e69ece1bf12c0d105700ac4d3d39bbea1b0c6c5d686dd"
cap_aes  = "64665c0229eb133aa76556cb072f8d2240c59ad0c62624c537831b526b9a83ef"
cap_sign = "94977e9fe32c0491a8a07709dc5225fb"

my_enc  = sub_4350_encrypt(raw)
my_aes  = encrypt_page(raw)
my_sign = sign_page(page, ts)

print("raw     :", raw)
print("enc  cap:", cap_enc)
print("enc  my :", my_enc)
print("enc  ok :", my_enc == cap_enc)
print("aes  cap:", cap_aes)
print("aes  my :", my_aes)
print("aes  ok :", my_aes == cap_aes)
print("sign cap:", cap_sign)
print("sign my :", my_sign)
print("sign ok :", my_sign == cap_sign)