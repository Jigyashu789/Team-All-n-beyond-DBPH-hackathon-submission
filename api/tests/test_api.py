import base64
import io
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as api  # noqa: E402


@pytest.fixture(scope="module")
def models():
    return api.load_models()


@pytest.fixture
def client(models, tmp_path, monkeypatch):
    monkeypatch.setattr(api, "REPORTS_FILE", tmp_path / "reports.xlsx")
    return api.create_app(*models).test_client()


def png_data_url():
    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGB", (40, 20), "red").save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()


def test_health(client):
    body = client.get("/health").get_json()
    assert body["status"] == "ok" and "Urgency" in body["categories"]


@pytest.mark.parametrize("path", ["/", "/analyze"])
def test_analyze_returns_json_list_aligned_with_tokens(client, path):
    tokens = [
        "Hurry! Only 2 left in stock",
        "Contact us",
        "",
        "Offer ends in 00:09:59",
        "14 people are viewing this right now",
        "Free shipping on orders over $100",
    ]
    r = client.post(path, json={"tokens": tokens})
    body = r.get_json()
    assert r.status_code == 200
    assert isinstance(body["result"], list) and len(body["result"]) == len(tokens)
    assert body["result"][2] == "Not Dark"  # empty string
    assert body["result"][0] == "Scarcity"
    assert body["result"][3] == "Urgency"
    assert body["result"][4] == "Social Proof"
    assert body["count"] == sum(x != "Not Dark" for x in body["result"])


def test_analyze_validates_input(client):
    assert client.post("/analyze", json={"tokens": "nope"}).status_code == 400
    assert client.post("/analyze", data="not json").status_code == 400
    assert client.post("/analyze", json={"tokens": ["x"] * (api.MAX_TOKENS + 1)}).status_code == 413
    assert client.post("/analyze", json={"tokens": []}).get_json() == {"result": [], "count": 0}


def test_report_saves_description_and_image_on_same_row(client):
    r = client.post("/report", json={"image": png_data_url(), "description": "Fake countdown"})
    assert r.status_code == 200
    client.post("/report", json={"image": png_data_url(), "description": "Hidden fee"})
    import openpyxl
    wb = openpyxl.load_workbook(api.REPORTS_FILE)
    ws = wb["Reports"]
    assert [ws.cell(row=i, column=1).value for i in (1, 2, 3)] == ["Description", "Fake countdown", "Hidden fee"]
    assert len(ws._images) == 2


def test_report_validation(client):
    assert client.post("/report", json={"image": png_data_url()}).status_code == 400
    assert client.post("/report", json={"image": "garbage", "description": "x"}).status_code == 400


def test_missing_model_files_trigger_retraining(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "PRESENCE_FILE", tmp_path / "p.joblib")
    monkeypatch.setattr(api, "CATEGORY_FILE", tmp_path / "c.joblib")
    import train
    monkeypatch.setattr(train, "PRESENCE_FILE", tmp_path / "p.joblib")
    monkeypatch.setattr(train, "CATEGORY_FILE", tmp_path / "c.joblib")
    monkeypatch.setattr(train, "HERE", tmp_path)
    presence, category = api.load_models()
    assert (tmp_path / "p.joblib").exists()
    assert api.classify(["Only 1 left!"], presence, category) == ["Scarcity"]


def test_cors_headers(client):
    r = client.options("/analyze", headers={"Origin": "chrome-extension://abc", "Access-Control-Request-Method": "POST"})
    assert r.headers["Access-Control-Allow-Origin"] == "*"
