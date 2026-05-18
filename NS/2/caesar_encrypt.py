# -*- coding: utf-8 -*-
"""
凯撒密码加密程序
Caesar Cipher Encryption

加密原理:
  对字符串中的每个字母，将其 ASCII 码偏移固定的位数（密钥 shift）。
  非字母字符保持不变。

  加密公式:
    大写字母: C = (P - 'A' + shift) % 26 + 'A'
    小写字母: C = (P - 'a' + shift) % 26 + 'a'
  其中 P 为明文字符, C 为密文字符。
"""


def caesar_encrypt(plaintext: str, shift: int) -> str:
    """
    使用凯撒密码对字符串进行加密。

    :param plaintext: 待加密的明文字符串
    :param shift:     偏移量（密钥），取值 1~25
    :return:          加密后的密文字符串
    """
    shift = shift % 26  # 防止偏移量超出范围
    result = []
    for ch in plaintext:
        if ch.isalpha():
            base = ord('A') if ch.isupper() else ord('a')
            encrypted = chr((ord(ch) - base + shift) % 26 + base)
            result.append(encrypted)
        else:
            result.append(ch)   # 非字母字符原样保留
    return ''.join(result)


def main():
    print("=" * 50)
    print("       凯撒密码加密程序")
    print("=" * 50)

    plaintext = input("\n请输入要加密的明文字符串: ")

    while True:
        try:
            shift = int(input("请输入偏移量（密钥，整数 1~25）: "))
            if 1 <= shift <= 25:
                break
            else:
                print("偏移量需在 1~25 之间，请重新输入。")
        except ValueError:
            print("请输入有效的整数。")

    ciphertext = caesar_encrypt(plaintext, shift)

    print("\n" + "-" * 50)
    print(f"明文  : {plaintext}")
    print(f"偏移量: {shift}")
    print(f"密文  : {ciphertext}")
    print("-" * 50)

    # 将密文保存到文件，供暴力破解程序使用
    with open("ciphertext.txt", "w", encoding="utf-8") as f:
        f.write(ciphertext)
    print("\n密文已保存到 ciphertext.txt，可供暴力破解程序使用。")


if __name__ == "__main__":
    main()
