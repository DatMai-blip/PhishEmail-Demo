# Cài đặt các thư viện (chạy lần đầu):
# pip install fastapi uvicorn pyngrok transformers torch nest-asyncio

import nest_asyncio
from pyngrok import ngrok
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from transformers import pipeline
import uvicorn
import asyncio

# ---------------------------------------------------------
# CẤU HÌNH TOKEN (Bắt buộc)
# ---------------------------------------------------------
NGROK_TOKEN = "36CgaVNsdx5BjshqIEGf1SmsqZY_3iXYETfAgQwpYKTJY2UQo"
ngrok.set_auth_token(NGROK_TOKEN)

# ---------------------------------------------------------
# TẢI MODEL
# ---------------------------------------------------------
MODEL_ID = "hoangchihien3011/xml-bert-roberta-phishing"

print(f"Đang tải model: {MODEL_ID} ...")
try:
    classifier = pipeline("text-classification", model=MODEL_ID)
    print("✅ Đã tải model thành công!")
except Exception as e:
    print(f"❌ Lỗi khi tải model: {e}")

# ---------------------------------------------------------
# KHỞI TẠO FASTAPI
# ---------------------------------------------------------
app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class PhishingInput(BaseModel):
    text: str

@app.get("/")
def home():
    return {"message": f"API đang chạy với model {MODEL_ID}"}

@app.post("/check-phishing")
def check_phishing(data: PhishingInput):
    """
    API nhận vào văn bản (email, tin nhắn) và trả về xác suất lừa đảo
    """
    result = classifier(data.text, truncation=True)
    return {"data": data.text, "prediction": result}

# ---------------------------------------------------------
# MỞ CỔNG RA INTERNET
# ---------------------------------------------------------
if __name__ == "__main__":
    ngrok.kill()
    public_url = ngrok.connect(8000).public_url
    print(f"\n{'='*60}")
    print(f"🌐 API Public URL: {public_url}")
    print(f"📝 Test Endpoint: {public_url}/docs")
    print(f"{'='*60}\n")
    print(f"⚠️  CẬP NHẬT URL NÀY VÀO script.js:")
    print(f"   const HUGGINGFACE_API_URL = '{public_url}/check-phishing';")
    print(f"{'='*60}\n")

    # Chạy Server
    nest_asyncio.apply()
    config = uvicorn.Config(app, host="0.0.0.0", port=8000, loop="asyncio")
    server = uvicorn.Server(config)

    async def run_uvicorn():
        await server.serve()

    asyncio.run(run_uvicorn())
