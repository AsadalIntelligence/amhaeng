"""Fixed screening samples shared by the tests and the manual report.

Persian and Arabic strings are built from codepoints so a look-alike
Arabic yeh or kaf cannot sneak in through the editor.
"""

ZWNJ = "\u200c"
FARSI_YEH = "\u06cc"
KEHEH = "\u06a9"
PEH = "\u067e"

SK_SELF_INTRO = (
    "안녕하세요. 서울에서 백엔드 개발자로 일한 지 6년 되었습니다. "
    "파이썬과 리액트로 결제 서비스를 만들었고, 데이터베이스 설계와 서버 운영을 담당했습니다. "
    "이력서를 첨부합니다. 팀과 화상회의로 협업했고, 클라우드 안전망과 모니터링을 구축했습니다. "
    "노동 관련 법규를 이해하며 원격으로 일하고 있습니다. 컴퓨터와 프로그램을 꾸준히 공부합니다. "
    "오류를 재현하는 테스트를 먼저 작성하는 편입니다."
)

NK_WITH_CHINESE_PUNCTUATION = (
    "리력서를 보냅니다. 봉사기 관리와 자료기지 설계가 전문입니다\uff0c"
    "웹 봉사기를 여러 해 운영했습니다\u3002"
)

PERSIAN_TEXT = (
    "\u0645\u0646 "
    + FARSI_YEH
    + KEHEH
    + " \u0628\u0631\u0646\u0627\u0645\u0647"
    + ZWNJ
    + "\u0646\u0648"
    + FARSI_YEH
    + "\u0633 \u0647\u0633\u062a\u0645 \u0648 \u0631\u0632\u0648\u0645\u0647"
    + ZWNJ
    + "\u0627\u0645 \u0631\u0627 \u0628\u0627 "
    + PEH
    + "\u0627"
    + FARSI_YEH
    + "\u062a\u0648\u0646 \u0645"
    + FARSI_YEH
    + ZWNJ
    + "\u0646\u0648"
    + FARSI_YEH
    + "\u0633\u0645."
)

ARABIC_TEXT = (
    "\u0623\u0646\u0627 \u0645\u0628\u0631\u0645\u062c \u0648\u0623\u0633\u062a\u062e\u062f\u0645 "
    "\u0643\u0648\u062f \u0628\u0627\u064a\u062b\u0648\u0646"
)

CLEAN_ENGLISH = (
    "I am a backend engineer in Seoul. I build Python services, review pull requests, "
    "and join video calls with the team. I have worked with React, PostgreSQL, and Docker "
    "for six years. Please find my resume attached."
)


def _swap_latin_e(word: str, index: int) -> str:
    chars = list(word)
    chars[index] = "\u0435"
    return "".join(chars)


ENGLISH_WITH_CYRILLIC_HOMOGLYPHS = (
    f"I am a software {_swap_latin_e('engineer', 5)} with "
    f"{_swap_latin_e('management', 5)} experience in Python and React."
)
