import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from billing.api import BillingApi


def test_pay_and_check_receipt():
    api = BillingApi(b"s" * 32)
    r = api.pay(api.session_cookie("cus_1"), "ord_9", 1250)
    assert api.check_receipt(r)
    assert not api.check_receipt(dict(r, body=r["body"].replace("1250", "1")))


def test_cookie_and_idempotency():
    api = BillingApi(b"s" * 32)
    assert api.customer_from_cookie(api.session_cookie("cus_1")) == "cus_1"
    assert api.customer_from_cookie("cus_1.deadbeef") is None
    assert api.pay("cus_1.deadbeef", "o", 1) is None
    assert BillingApi.idempotency_key("c", b"x") == BillingApi.idempotency_key("c", b"x")


def test_receipt_book_shared_between_instances():
    from billing.receipts import ReceiptBook
    book = ReceiptBook()
    r = BillingApi(b"a" * 32, book).pay(BillingApi(b"a" * 32, book).session_cookie("c"), "o", 3)
    assert BillingApi(b"b" * 32, book).check_receipt(r)
