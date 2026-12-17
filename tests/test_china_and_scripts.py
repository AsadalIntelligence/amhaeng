"""China, Iran, and Russia checks score only against a contradicting claim."""

from amhaeng.detectors.china_markers import scan_china
from amhaeng.detectors.linguistic_unicode import scan_linguistic
from amhaeng.detectors.script_variants import scan_script_variants


def test_simplified_and_mainland_words_need_a_taiwan_or_hong_kong_claim():
    alone = scan_linguistic("我用软件和网络做视频。")
    assert alone["risk_score"] == 0
    assert not any(item["category"] == "prc_script_contradiction" for item in alone["matched_indicators"])
    taiwan = scan_linguistic("I was born in Taipei. 我用软件和网络做视频。")
    hits = [item for item in taiwan["matched_indicators"] if item["category"] == "prc_script_contradiction"]
    assert len(hits) == 1
    assert hits[0]["weight"] == 28
    japan = scan_linguistic("I live in Tokyo. 国と体を書く。")
    assert not any(item["category"] == "prc_script_contradiction" for item in japan["matched_indicators"])


def test_one_simplified_character_stays_a_watch():
    result = scan_linguistic("I am from Hong Kong. 门")
    assert result["risk_score"] == 0
    assert any(item["category"] == "prc_claim_watch" for item in result["context_observations"])


def test_gbk_and_payment_and_clock_follow_the_claim():
    gbk = scan_linguistic("I live in Taipei. charset=gbk")
    assert any(item["category"] == "prc_encoding_contradiction" for item in gbk["matched_indicators"])
    beijing = scan_linguistic("I live in Beijing. charset=gbk")
    assert not any(item["category"] == "prc_encoding_contradiction" for item in beijing["matched_indicators"])
    pay = scan_linguistic("I live in Austin. Please pay my salary by WeChat Pay.")
    assert any(item["category"] == "prc_payment_rail" for item in pay["matched_indicators"])
    home = scan_linguistic("I live in Beijing. Please pay my salary by Alipay.")
    assert home["risk_score"] == 0 or not any(item["category"] == "prc_payment_rail" for item in home["matched_indicators"])
    clock = scan_linguistic("I live in Austin. My hours are UTC+8.")
    assert any(item["category"] == "prc_timezone_contradiction" for item in clock["matched_indicators"])
    shared = scan_linguistic("I live in Singapore. My hours are UTC+8.")
    assert not any(item["category"] == "prc_timezone_contradiction" for item in shared["matched_indicators"])


def test_network_talent_infra_and_border_city_need_an_outside_claim():
    net = scan_linguistic("I live in Austin and I need a VPN to open Google.")
    assert any(item["category"] == "prc_network_tell" for item in net["matched_indicators"])
    local = scan_linguistic("I live in Beijing. The great firewall blocks Google.")
    assert not any(item["category"] == "prc_network_tell" for item in local["matched_indicators"])
    talent = scan_linguistic("I live in London. Please send the firmware files.")
    assert any(item["category"] == "prc_talent_elicitation" for item in talent["matched_indicators"])
    quiet = scan_linguistic("Please send the firmware files.")
    assert quiet["risk_score"] == 0
    infra = scan_linguistic("I live in Austin. My server is on Aliyun.")
    assert any(item["category"] == "prc_hosted_infra" for item in infra["matched_indicators"])
    front = scan_linguistic("I live in Austin. My company in Shenyang will invoice.")
    front_hits = [item for item in front["matched_indicators"] if item["category"] == "prc_front_company"]
    assert len(front_hits) == 1
    assert "shenyang" not in front_hits[0]["evidence"].casefold()
    quoted = scan_linguistic('I live in Austin. The article said "Shenyang company will invoice".')
    assert not any(item["category"] == "prc_front_company" for item in quoted["matched_indicators"])
    resident = scan_china("I live in Shenyang. My company will invoice.")
    assert not any(item["category"] == "prc_front_company" for item in resident)


def test_iran_script_scores_only_against_a_non_iran_claim():
    letters = "این یک متن با پ و چ و ژ و گ و ی و ک است"
    alone = scan_linguistic(letters)
    assert alone["risk_score"] == 0
    assert any(item["category"] == "iran_script_watch" for item in alone["context_observations"])
    cairo = scan_linguistic("I was born in Cairo. " + letters)
    hits = [item for item in cairo["matched_indicators"] if item["category"] == "iran_script_contradiction"]
    assert len(hits) == 1
    tehran = scan_linguistic("I live in Tehran. " + letters)
    assert not any(item["category"] == "iran_script_contradiction" for item in tehran["matched_indicators"])
    arabic = scan_linguistic("I was born in Cairo. هذا كتاب عربي يا كريم.")
    assert not any(item["category"] == "iran_script_contradiction" for item in arabic["matched_indicators"])
    hijri = scan_linguistic("I am Egyptian. سال ۱۴۰۲ solar hijri")
    assert any(item["category"] == "iran_script_contradiction" for item in hijri["matched_indicators"])
    offset = scan_script_variants("I live in Dubai. The clock is UTC+3:30.")
    assert any(item["category"] == "iran_script_contradiction" for item in offset)
    bare_year = scan_script_variants("The invoice is 1402 dollars.")
    assert bare_year == []


def test_russian_letters_score_only_against_ukraine_or_a_non_russian_claim():
    alone = scan_linguistic("Это письмо с буквой ы и э и ъ и ё.")
    assert alone["risk_score"] == 0
    kyiv = scan_linguistic("I am from Kyiv. Это письмо с буквой ы.")
    assert any(item["category"] == "ru_script_contradiction" for item in kyiv["matched_indicators"])
    moscow = scan_linguistic("I live in Moscow. Это письмо с буквой ы.")
    assert not any(item["category"] == "ru_script_contradiction" for item in moscow["matched_indicators"])
    ukrainian = scan_linguistic("I am from Kyiv. Українська мова має і ї є ґ.")
    assert not any(item["category"] == "ru_script_contradiction" for item in ukrainian["matched_indicators"])
    keyboard = scan_linguistic("ghbdtn")
    assert keyboard["risk_score"] == 0
    abroad = scan_linguistic("I live in Austin. ghbdtn")
    assert any(item["category"] == "ru_script_contradiction" for item in abroad["matched_indicators"])
    encoded = scan_linguistic("I am Ukrainian. The file says windows-1251.")
    assert any(item["category"] == "ru_script_contradiction" for item in encoded["matched_indicators"])
    encoded_home = scan_linguistic("I live in Moscow. The file says koi8-r.")
    assert not any(item["category"] == "ru_script_contradiction" for item in encoded_home["matched_indicators"])
