import os
import docx
import PyPDF2
from flask import Flask, request, jsonify
from flask_cors import CORS
from google import genai
from google.genai import types
import requests
from werkzeug.utils import secure_filename
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
# More robust CORS configuration for API endpoints
CORS(app, resources={r"/api/*": {"origins": "*"}})

# Configuration
# UPLOAD_FOLDER is no longer needed as we are processing files in memory.
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY")
client = genai.Client(api_key=GEMINI_API_KEY)
BERT_MODEL_URL = "http://localhost:8501/v1/models/phishing_model:predict"

def analyze_with_bert(email_content):
    """Analyzes email content using the BERT model."""
    try:
        payload = {"instances": [email_content]}
        response = requests.post(BERT_MODEL_URL, json=payload, timeout=5)
        response.raise_for_status()
        prediction = response.json()['predictions'][0][0]
        result = "phishing" if prediction == 1 else "safe"
        return {"result": result, "keywords": [], "source": "BERT"}
    except requests.exceptions.RequestException as e:
        print(f"BERT model API error: {e}")
        return None

def analyze_with_gemini(email_content):
    """Analyzes email content using the Gemini API."""
    prompt = f"""
    ### VAI TRÒ (ROLE)
    Bạn là một chuyên gia an ninh mạng hàng đầu (Senior Cybersecurity Analyst) chuyên về Social Engineering và phát hiện lừa đảo. Nhiệm vụ của bạn là bảo vệ người dùng bằng cách phân tích nội dung email dưới đây.

    ### TIÊU CHÍ PHÂN TÍCH (CRITERIA)
    Hãy xem xét kỹ lưỡng các yếu tố sau:
    1.  **Tính khẩn cấp/Đe dọa (Urgency/Fear):** Email có thúc giục hành động ngay lập tức không? (VD: "Khóa tài khoản", "Hết hạn trong 24h").
    2.  **Mạo danh (Impersonation):** Người gửi có giả danh các tổ chức lớn (Google, Facebook, Ngân hàng) nhưng văn phong thiếu chuyên nghiệp hoặc yêu cầu lạ không?
    3.  **Yêu cầu dữ liệu (Data Request):** Có yêu cầu nhấp link lạ, nhập mật khẩu, OTP hoặc tải file đính kèm không?
    4.  **Dấu hiệu ngôn ngữ:** Sai chính tả, ngữ pháp, hoặc cách dùng từ không tự nhiên (thường thấy ở email lừa đảo dịch tự động).

    ### QUY ĐỊNH ĐẦU RA (OUTPUT CONSTRAINTS) - CỰC KỲ QUAN TRỌNG
    1.  **CHỈ TRẢ VỀ JSON THUẦN TÚY.**
    2.  **KHÔNG** sử dụng Markdown block (không dùng ```json hay ```).
    3.  **KHÔNG** viết bất kỳ lời dẫn hay giải thích nào bên ngoài JSON.
    4.  Nếu email ngắn hoặc vô nghĩa, hãy cố gắng đánh giá dựa trên từ khóa, nếu không thể xác định, hãy mặc định là "safe" nhưng confidence là "Low".

    ### CẤU TRÚC JSON (SCHEMA)
    Phản hồi của bạn phải khớp chính xác với cấu trúc JSON sau:
    {{
        "result": "phishing" | "safe",
        "confidence_score": "High" | "Medium" | "Low",
        "keywords": ["từ_khóa_1", "từ_khóa_2", "từ_khóa_3"],
        "analysis_summary": "Giải thích ngắn gọn 1 câu bằng tiếng Việt tại sao lại đưa ra kết quả này."
    }}

    ### DỮ LIỆU ĐẦU VÀO (INPUT DATA)
    ---
    {email_content}
    ---
    """
    try:
        response = client.models.generate_content(
            model='gemini-2.5-flash',
            contents=prompt,
            config=types.GenerateContentConfig(response_mime_type="application/json"),
        )
        return response.text
    except Exception as e:
        print(f"Gemini API error: {e}")
        return None

@app.route('/api/analyze', methods=['POST'])
def analyze_email():
    """Analyzes email text from a direct input or after extraction."""
    data = request.json
    email_content = data.get('email', '')
    if not email_content:
        return jsonify({"error": "No email content provided"}), 400

    # 1. Try BERT model (if you want backend to control the fallback)
    # Note: The frontend is already handling this, so this is a secondary check.
    # bert_result = analyze_with_bert(email_content)
    # if bert_result:
    #     return jsonify(bert_result)

    # 2. Fallback to Gemini API
    gemini_result = analyze_with_gemini(email_content)
    if gemini_result:
        return gemini_result, 200, {'Content-Type': 'application/json'}

    # 3. Final fallback
    return jsonify({"result": "safe", "keywords": [], "source": "Default"})

@app.route('/api/upload', methods=['POST'])
def upload_file():
    """Extracts text from an uploaded file stream (.txt, .pdf, .docx)."""
    if 'file' not in request.files:
        return jsonify({"error": "No file part"}), 400
    file = request.files['file']
    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400

    if file:
        filename = secure_filename(file.filename)
        extracted_text = ""
        try:
            if filename.lower().endswith('.txt'):
                # Read the stream and decode it from bytes to string
                extracted_text = file.read().decode('utf-8')
            elif filename.lower().endswith('.pdf'):
                # PyPDF2 can read the file-like object (stream) directly
                reader = PyPDF2.PdfReader(file)
                for page in reader.pages:
                    extracted_text += page.extract_text() or ""
            elif filename.lower().endswith('.docx'):
                # python-docx can also read the file-like object (stream) directly
                doc = docx.Document(file)
                for para in doc.paragraphs:
                    extracted_text += para.text + '\n'
            else:
                return jsonify({"error": "Unsupported file type"}), 400
        except Exception as e:
            return jsonify({"error": f"Error processing file: {str(e)}"}), 500
        
        return jsonify({"text": extracted_text})

    return jsonify({"error": "File upload failed"}), 500

if __name__ == '__main__':
    app.run(debug=True, port=5000)