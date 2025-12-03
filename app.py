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

# BERT model is replaced by FastAPI Hugging Face model (called from frontend)
# BERT_MODEL_URL = "http://localhost:8501/v1/models/phishing_model:predict"

def analyze_with_gemini(email_content):
    """Analyzes email content using the Gemini API."""
    prompt = f"""
    ### VAI TRÒ (ROLE)
    Bạn là một chuyên gia an ninh mạng hàng đầu (Senior Cybersecurity Analyst) chuyên về Social Engineering và phát hiện lừa đảo. Nhiệm vụ của bạn là bảo vệ người dùng bằng cách phân tích chi tiết nội dung email dưới đây.

    ### TIÊU CHÍ PHÂN TÍCH (CRITERIA)
    Hãy xem xét kỹ lưỡng và phân tích CHI TIẾT các yếu tố sau:
    1.  **Tính khẩn cấp/Đe dọa (Urgency/Fear):** Email có thúc giục hành động ngay lập tức không? (VD: "Khóa tài khoản", "Hết hạn trong 24h"). Phân tích cụ thể các cụm từ gây áp lực.
    2.  **Mạo danh (Impersonation):** Người gửi có giả danh các tổ chức lớn (Google, Facebook, Ngân hàng) nhưng văn phong thiếu chuyên nghiệp hoặc yêu cầu lạ không? Kiểm tra địa chỉ email, tên miền.
    3.  **Yêu cầu dữ liệu (Data Request):** Có yêu cầu nhấp link lạ, nhập mật khẩu, OTP hoặc tải file đính kèm không? Phân tích các link và yêu cầu bất thường.
    4.  **Dấu hiệu ngôn ngữ:** Sai chính tả, ngữ pháp, hoặc cách dùng từ không tự nhiên (thường thấy ở email lừa đảo dịch tự động).
    5.  **Cấu trúc và định dạng:** Email có thiết kế chuyên nghiệp không? Logo, chữ ký, thông tin liên hệ có hợp lệ không?
    6.  **Mức độ nguy hiểm:** Đánh giá tác động nếu người dùng bị lừa (mất tài khoản, mất tiền, lộ thông tin cá nhân).

    ### QUY ĐỊNH ĐẦU RA (OUTPUT CONSTRAINTS) - CỰC KỲ QUAN TRỌNG
    1.  **CHỈ TRẢ VỀ JSON THUẦN TÚY.**
    2.  **KHÔNG** sử dụng Markdown block (không dùng ```json hay ```).
    3.  **KHÔNG** viết bất kỳ lời dẫn hay giải thích nào bên ngoài JSON.
    4.  **PHÂN TÍCH CHI TIẾT:** Mục "detailed_analysis" phải có ít nhất 3-5 câu giải thích cụ thể.

    ### CẤU TRÚC JSON (SCHEMA)
    Phản hồi của bạn phải khớp chính xác với cấu trúc JSON sau:
    {{
        "result": "phishing" | "safe",
        "confidence_score": "High" | "Medium" | "Low",
        "keywords": ["từ_khóa_nguy_hiểm_1", "từ_khóa_nguy_hiểm_2", "từ_khóa_nguy_hiểm_3"],
        "analysis_summary": "Tóm tắt ngắn gọn kết luận (1-2 câu)",
        "detailed_analysis": "Phân tích chi tiết từng yếu tố: tính khẩn cấp, mạo danh, yêu cầu dữ liệu, ngôn ngữ, cấu trúc email. Giải thích rõ ràng tại sao đây là email lừa đảo hoặc an toàn. Đưa ra các bằng chứng cụ thể từ nội dung email.",
        "risk_level": "Critical" | "High" | "Medium" | "Low" | "None",
        "recommendations": ["Khuyến nghị 1 cho người dùng", "Khuyến nghị 2", "Khuyến nghị 3"]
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

    # Call Gemini API for detailed analysis
    gemini_result = analyze_with_gemini(email_content)
    if gemini_result:
        return gemini_result, 200, {'Content-Type': 'application/json'}

    # Final fallback
    return jsonify({"result": "safe", "keywords": [], "source": "Default", "detailed_analysis": "Không thể phân tích email này."})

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