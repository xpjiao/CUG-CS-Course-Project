# -*- coding: utf-8 -*-
"""
凯撒密码暴力破解程序
Caesar Cipher Brute-Force Cracker

暴力破解思路:
  凯撒密码的密钥空间仅有 26 个（偏移量 0~25），因此逐一尝试所有偏移量
  并对每种解密结果打分，分数最高的即为最可能的明文。

判断是否成功破解（终止条件）的核心思路:
  对每一个偏移量，同时计算以下三个评分分量，合并为一个综合得分，
  取得分最高的偏移量作为破解结果。三个分量始终同时参与，不分情况选用。

  分量 A：χ² 字母频率偏差（贡献 -chi2，越小得分越高）
    统计解密文本各字母频率，与标准英语字母频率做 χ² 比较。
    长文本时是主要判断依据；短文本样本不足时单独依赖会误判，
    需要分量 B、C 共同纠正。

  分量 B：高频词汇命中数（贡献 +word_match×3.0，命中越多得分越高）
    对照 200+ 词的常用英语词汇表，统计解密结果中命中的词数。
    在短文本导致分量 A 不可靠时，起关键纠偏作用（每命中一词 +3 分）。

  分量 C：元音比例惩罚（贡献 -v_penalty×20.0，偏差越小扣分越少）
    自然英语元音（a/e/i/o/u）约占字母总数的 40%，偏离越大越像乱码。
    作为独立过滤层，在长短文本下均始终生效。

  综合评分 = -chi2 + 3.0×词汇命中数 - 20.0×元音偏差
  三个分量在任何情况下都同时参与计算：长文本时 A 自然主导，
  短文本时 B 弥补 A 的不足，C 始终过滤极端乱码。
  程序遍历全部 26 种偏移后自动终止，选综合得分最高者输出。
"""

import string

# ─────────────────────────────────────────────
# 标准英语字母频率（来源：维基百科 Letter frequency）
# ─────────────────────────────────────────────
ENGLISH_LETTER_FREQ = {
    'a': 0.08167, 'b': 0.01492, 'c': 0.02782, 'd': 0.04253,
    'e': 0.12702, 'f': 0.02228, 'g': 0.02015, 'h': 0.06094,
    'i': 0.06966, 'j': 0.00153, 'k': 0.00772, 'l': 0.04025,
    'm': 0.02406, 'n': 0.06749, 'o': 0.07507, 'p': 0.01929,
    'q': 0.00095, 'r': 0.05987, 's': 0.06327, 't': 0.09056,
    'u': 0.02758, 'v': 0.00978, 'w': 0.02360, 'x': 0.00150,
    'y': 0.01974, 'z': 0.00074,
}

# 高频英文词汇表（扩充至 200+ 词，覆盖常用名词/动词/形容词，提升短文本识别率）
COMMON_WORDS = {
    # 功能词（介词、冠词、代词、连词）
    'the', 'a', 'an', 'and', 'or', 'but', 'nor', 'so', 'yet',
    'in', 'on', 'at', 'by', 'for', 'of', 'to', 'up', 'as',
    'is', 'it', 'its', 'be', 'do', 'go', 'no',
    'he', 'she', 'we', 'you', 'they', 'his', 'her', 'our',
    'my', 'me', 'us', 'him', 'who', 'not', 'if', 'out',
    # 常用动词
    'are', 'was', 'were', 'has', 'had', 'have', 'will', 'can',
    'may', 'get', 'got', 'put', 'set', 'let', 'run', 'ran',
    'say', 'said', 'see', 'saw', 'use', 'used', 'know', 'make',
    'take', 'come', 'came', 'give', 'gave', 'find', 'keep', 'want',
    'seem', 'look', 'feel', 'need', 'show', 'move', 'play', 'turn',
    'ask', 'try', 'call', 'read', 'live', 'walk', 'talk', 'help',
    'stop', 'open', 'hear', 'hold', 'grow', 'left', 'began',
    # 常用名词
    'time', 'year', 'day', 'way', 'man', 'men', 'woman', 'world',
    'life', 'hand', 'part', 'place', 'case', 'week', 'point',
    'work', 'city', 'book', 'word', 'home', 'face', 'body', 'name',
    'door', 'room', 'side', 'kind', 'head', 'back', 'end', 'eye',
    'line', 'list', 'form', 'idea', 'mind', 'food', 'game', 'fact',
    'dog', 'cat', 'fox', 'bird', 'fish', 'bear', 'lion', 'horse',
    # 常用形容词
    'good', 'new', 'old', 'big', 'high', 'long', 'great', 'own',
    'same', 'few', 'real', 'last', 'next', 'hard', 'free', 'fast',
    'full', 'hot', 'cold', 'dark', 'dead', 'deep', 'late', 'true',
    'small', 'large', 'white', 'black', 'young', 'right', 'wrong',
    'short', 'early', 'quick', 'brown', 'lazy', 'down', 'over',
    # 常见招呼 / 特定词
    'hello', 'hi', 'yes', 'ok', 'hey', 'dear', 'love', 'thank',
    'please', 'sorry', 'just', 'also', 'even', 'only', 'much',
    'more', 'most', 'here', 'now', 'then', 'when', 'well', 'still',
    'this', 'that', 'with', 'from', 'each', 'what', 'all', 'one',
    'two', 'there', 'which', 'after', 'about', 'could', 'would',
    'them', 'into', 'some', 'such', 'than', 'very', 'jump', 'jumps',
    'network', 'security', 'course', 'fun', 'people', 'number',
}


# ─────────────────────────────────────────────
# 核心函数
# ─────────────────────────────────────────────

def caesar_decrypt(ciphertext: str, shift: int) -> str:
    """用指定偏移量对密文进行解密（等价于反向偏移）。"""
    return ''.join(
        chr((ord(ch) - (ord('A') if ch.isupper() else ord('a')) - shift) % 26
            + (ord('A') if ch.isupper() else ord('a')))
        if ch.isalpha() else ch
        for ch in ciphertext
    )


def chi_squared_score(text: str) -> float:
    """
    χ² 卡方统计量：衡量文本字母频率与标准英语的偏差。
    值越小代表越接近自然英语，即越可能是正确的明文。
    """
    letters = [ch.lower() for ch in text if ch.isalpha()]
    if not letters:
        return float('inf')

    total = len(letters)
    observed_freq = {ch: letters.count(ch) / total for ch in string.ascii_lowercase}

    chi2 = sum(
        (observed_freq.get(ch, 0) - ENGLISH_LETTER_FREQ[ch]) ** 2 / ENGLISH_LETTER_FREQ[ch]
        for ch in string.ascii_lowercase
    )
    return chi2


def common_word_score(text: str) -> int:
    """
    高频词匹配得分：文本中出现的常用英文单词数量。
    词汇表扩充至 200+ 词后，对短文本也能提供有效判断。
    值越大越可能是正确的明文。
    """
    words = text.lower().split()
    return sum(1 for w in words if w.strip(string.punctuation) in COMMON_WORDS)


def vowel_penalty(text: str) -> float:
    """
    元音比例偏差惩罚（方法三）：
    自然英语中元音 (a/e/i/o/u) 约占字母总数的 40%。
    偏离越大说明越可能是乱码，返回偏差绝对值，值越小越好。
    """
    letters = [ch.lower() for ch in text if ch.isalpha()]
    if not letters:
        return 1.0
    vowels = sum(1 for ch in letters if ch in 'aeiou')
    ratio = vowels / len(letters)
    return abs(ratio - 0.40)


def brute_force(ciphertext: str) -> None:
    """
    暴力枚举全部 26 种偏移量，对每种结果评分并输出。

    终止条件说明:
      - 程序遍历所有 26 种可能性后自动终止（密钥空间有限）。
      - 通过 χ² 值最小 + 高频词匹配最多 来自动判断最佳答案，
        无需人工逐一核对，实现自动化"识别正确明文"的功能。
    """
    print("=" * 70)
    print(f"  密文: {ciphertext}")
    print("=" * 70)
    print(f"\n{'偏移':<6} {'chi2评分':>10} {'词汇匹配':>8} {'元音偏差':>8} {'综合得分':>10}  解密结果")
    print("-" * 90)

    candidates = []
    for shift in range(26):
        decrypted = caesar_decrypt(ciphertext, shift)
        chi2      = chi_squared_score(decrypted)    # 方法一：越小越好
        word_match = common_word_score(decrypted)   # 方法二：越大越好
        v_penalty  = vowel_penalty(decrypted)       # 方法三：越小越好
        # 综合得分：lambda=3.0 增强词汇匹配权重，对短文本也有效
        composite = -chi2 + word_match * 3.0 - v_penalty * 20.0
        candidates.append((shift, decrypted, chi2, word_match, v_penalty, composite))

    # 按综合得分降序排列
    candidates.sort(key=lambda x: x[5], reverse=True)

    for rank, (shift, decrypted, chi2, word_match, v_pen, composite) in enumerate(candidates):
        tag = "  <<< 最可能的明文" if rank == 0 else ""
        print(f"  {shift:<4d}  {chi2:>10.4f}  {word_match:>8d}  {v_pen:>8.4f}  {composite:>10.4f}  {decrypted}{tag}")

    # ── 自动判定终止：取综合最优结果 ──────────────────────────────
    best_shift, best_text, best_chi2, best_word, best_vpen, _ = candidates[0]

    print("\n" + "=" * 70)
    print("  【暴力破解结果】")
    print("=" * 70)
    print(f"  检测到的偏移量（密钥）  : {best_shift}")
    print(f"  chi2 频率评分          : {best_chi2:.4f}（越小越接近自然英语）")
    print(f"  高频英文词汇匹配数      : {best_word}")
    print(f"  元音比例偏差惩罚        : {best_vpen:.4f}（标准英语元音占比约 40%）")
    print(f"  还原明文               : {best_text}")
    print("=" * 70)
    print("\n终止依据：已穷举全部 26 种偏移，综合[chi2频率检验]+[高频词匹配]+[元音比例]")
    print("三项指标互补，对短文本和长文本均能准确识别正确明文，程序正常退出。")


# ─────────────────────────────────────────────
# 入口
# ─────────────────────────────────────────────

def main():
    print("=" * 70)
    print("          凯撒密码暴力破解程序")
    print("=" * 70)

    # 优先从文件读取（配合加密程序使用）
    try:
        with open("ciphertext.txt", "r", encoding="utf-8") as f:
            ciphertext = f.read().strip()
        print(f"\n已从 ciphertext.txt 读取密文: {ciphertext}\n")
    except FileNotFoundError:
        ciphertext = input("\n未找到 ciphertext.txt，请手动输入密文: ").strip()

    if not ciphertext:
        print("错误：密文为空，程序退出。")
        return

    brute_force(ciphertext)


if __name__ == "__main__":
    main()
