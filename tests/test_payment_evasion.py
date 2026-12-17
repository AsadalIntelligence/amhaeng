"""Salary rails score. A technical mention and a quotation do not."""

from amhaeng.detectors.payment_rails import scan_payment


def test_paypal_and_usdt_on_tron_score_higher_for_a_full_time_role():
    paypal, _ = scan_payment("I am a full-time W-2 employee. Pay my salary via PayPal.")
    assert any(item["category"] == "paypal_salary" and item["weight"] == 28 for item in paypal)
    coin, _ = scan_payment("Full-time role. I prefer to be paid in USDT on TRON.")
    assert any(item["category"] == "major_coin_salary" and item["weight"] == 28 for item in coin)
    assert coin[0]["source"].startswith("https://")
    assert "payroll" in coin[0]["description"].lower() or "State Department" in coin[0]["description"]


def test_wise_freelancer_scores_with_a_benign_explanation():
    scored, _ = scan_payment("I am an independent freelancer. Please pay my invoices through Wise.")
    assert scored[0]["category"] == "payment_rail_request"
    assert scored[0]["weight"] == 18
    from amhaeng.detectors.conversation_analysis import analyze_conversation

    result = analyze_conversation("I am an independent freelancer. Please pay my invoices through Wise.")
    row = next(item for item in result["matched_indicators"] if item["category"] == "payment_rail_request")
    assert any("Payoneer" in line or "Wise" in line for line in row["benign_explanations"])


def test_quotation_and_engineering_mention_do_not_score():
    quoted, _ = scan_payment('The advisory says "prefer to be paid in USDT on TRON".')
    assert not any(item["category"] == "major_coin_salary" for item in quoted)
    mention, _ = scan_payment("I built a USDT smart contract and a TRON parser.")
    assert mention == []


def test_third_party_finance_structures_score():
    text = "\n".join(
        [
            "My accountant will invoice you.",
            "The bank account is not in my name.",
            "Change the receiving account.",
            "The contracting party is my new company. It was just incorporated.",
        ]
    )
    scored, _ = scan_payment(text)
    categories = {item["category"] for item in scored}
    assert {"intermediary_billing", "payee_identity_mismatch", "payee_change", "shell_contracting_party"} <= categories
    quoted, _ = scan_payment('The report says "my accountant will invoice you".')
    assert not any(item["category"] == "intermediary_billing" for item in quoted)


def test_privacy_split_gift_advance_and_switch_score():
    text = "\n".join(
        [
            "Prefer to be paid in Monero.",
            "Split the salary across many wallets.",
            "Pay my salary in gift cards.",
            "Send a USDT deposit before I start.",
            "Switch the payment rail to BTC.",
        ]
    )
    scored, _ = scan_payment(text)
    categories = {item["category"] for item in scored}
    assert {"privacy_coin_salary", "split_wallet_payments", "gift_card_salary", "crypto_advance", "payment_rail_switch"} <= categories
    assert all(item["weight"] > 0 for item in scored)
