document.addEventListener('DOMContentLoaded', () => {
    // 1. Get DOM elements
    const inputElement = document.getElementById('email-input');
    const analyzeButton = document.getElementById('analyze-button');
    const resultSection = document.getElementById('result-section');
    const verdictBox = document.getElementById('verdict-box');
    const verdictTitle = document.getElementById('verdict-title'); // New element
    const verdictText = document.getElementById('verdict-text');
    const highlightedEmail = document.getElementById('highlighted-email');
    const loadingSpinner = document.getElementById('loading-spinner');
    const explanationContent = document.getElementById('explanation-content');
    
    const fileInput = document.getElementById('file-input');
    const uploadButton = document.getElementById('upload-label-button');
    const fileNameSpan = document.getElementById('file-name');

    // URLs for the APIs
    const UPLOAD_API_URL = 'http://127.0.0.1:5000/api/upload';
    const HUGGINGFACE_API_URL = 'https://superindifferent-ichthyological-laverna.ngrok-free.dev/check-phishing';
    const GEMINI_API_URL = 'http://127.0.0.1:5000/api/analyze';

    // --- Event Listeners ---

    inputElement.addEventListener('input', () => {
        analyzeButton.disabled = inputElement.value.trim().length === 0;
    });

    uploadButton.addEventListener('click', () => {
        fileInput.click();
    });

    fileInput.addEventListener('change', async (event) => {
        const file = event.target.files[0];
        if (!file) {
            fileNameSpan.textContent = "Chưa có tệp nào được chọn";
            return;
        }

        fileNameSpan.textContent = `Đang xử lý: ${file.name}...`;
        const formData = new FormData();
        formData.append('file', file);

        setLoadingState(true, 'Reading File...');

        try {
            const response = await fetch(UPLOAD_API_URL, {
                method: 'POST',
                body: formData,
            });

            const data = await response.json();

            if (!response.ok) {
                throw new Error(data.error || 'An unknown error occurred on the server.');
            }

            inputElement.value = data.text;
            inputElement.dispatchEvent(new Event('input'));
            fileNameSpan.textContent = `Loaded: ${file.name}`;

        } catch (error) {
            console.error('File upload error:', error);
            alert(`Could not read file: ${error.message}`);
            fileNameSpan.textContent = `Error: ${file.name}`;
        } finally {
            setLoadingState(false);
            // By using setTimeout, we allow the browser's event loop to finish
            // processing the 'change' event before we reset the input. This
            // prevents a strange race condition where the textarea gets cleared.
            setTimeout(() => {
                fileInput.value = '';
            }, 0);
        }
    });

    analyzeButton.addEventListener('click', async () => {
        const emailContent = inputElement.value.trim();
        if (emailContent === "") return;

        setLoadingState(true, 'Analyzing...');

        try {
            console.log("Attempting analysis with Hugging Face model...");
            const response = await fetch(HUGGINGFACE_API_URL, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ text: emailContent })
            });

            if (!response.ok) throw new Error(`HTTP error! Status: ${response.status}`);

            const hfData = await response.json();
            // hfData.prediction có dạng: [{'label': 'Benign', 'score': 0.507}]
            const prediction = hfData.prediction[0];
            const label = prediction.label; // 'Benign' hoặc 'Phishing'
            const score = (prediction.score * 100).toFixed(2);
            
            console.log("Hugging Face model successful. Label:", label, "Score:", score + '%');
            
            // Gọi thêm Gemini API để lấy phân tích chi tiết
            try {
                console.log("Fetching detailed analysis from Gemini...");
                const geminiResponse = await fetch(GEMINI_API_URL, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ email: emailContent })
                });

                if (geminiResponse.ok) {
                    const geminiData = JSON.parse(await geminiResponse.text());
                    console.log("Gemini analysis successful");
                    // Hiển thị kết quả từ HF model + phân tích chi tiết từ Gemini
                    displayResult(
                        label, 
                        emailContent, 
                        geminiData.keywords || [], 
                        `${score}%`,
                        geminiData.detailed_analysis || geminiData.analysis_summary,
                        geminiData.risk_level,
                        geminiData.recommendations
                    );
                } else {
                    throw new Error("Gemini API failed");
                }
            } catch (geminiError) {
                console.warn("Gemini API failed, showing basic result:", geminiError.message);
                // Nếu Gemini lỗi, chỉ hiển thị kết quả từ HF model
                displayResult(label, emailContent, [], `${score}%`, `Model classification: ${label} with ${score}% confidence`);
            }

        } catch (hfError) {
            console.warn("Hugging Face model failed:", hfError.message, "Falling back to Gemini API...");
            try {
                const geminiResponse = await fetch(GEMINI_API_URL, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ email: emailContent })
                });

                if (!geminiResponse.ok) throw new Error(`HTTP error! Status: ${geminiResponse.status}.`);

                const geminiData = JSON.parse(await geminiResponse.text());
                console.log("Gemini API successful. Result:", geminiData.result);
                // Chuyển đổi nhãn: safe -> Benign, phishing -> Phishing
                const geminiLabel = geminiData.result.toLowerCase() === 'safe' ? 'Benign' : 'Phishing';
                displayResult(
                    geminiLabel, 
                    emailContent, 
                    geminiData.keywords || [], 
                    geminiData.confidence_score || 'Medium',
                    geminiData.detailed_analysis || geminiData.analysis_summary,
                    geminiData.risk_level,
                    geminiData.recommendations
                );

            } catch (geminiError) {
                console.error("Gemini API also failed:", geminiError.message);
                alert("Both analysis models are currently unavailable. Defaulting to a 'Benign' result.");
                displayResult('Benign', emailContent, [], 'N/A');
            }
        } finally {
            setLoadingState(false);
        }
    });

    // --- Helper Functions ---

    function setLoadingState(isLoading, message = 'Analyzing...') {
        if (isLoading) {
            analyzeButton.disabled = true;
            analyzeButton.innerHTML = `🔍 ${message}`;
            resultSection.classList.add('hidden'); // Hide results while loading
            loadingSpinner.classList.remove('hidden');
        } else {
            analyzeButton.disabled = (inputElement.value.trim().length === 0);
            analyzeButton.innerHTML = `Phân tích`;
            loadingSpinner.classList.add('hidden');
        }
    }

    function displayResult(result, content, keywords, confidence, detailedAnalysis = null, riskLevel = null, recommendations = null) {
        resultSection.classList.remove('hidden');
        loadingSpinner.classList.add('hidden'); // Ensure spinner is hidden

        const isPhish = result.toLowerCase() === 'phishing';
        verdictBox.className = 'verdict'; // Reset classes
        
        if (isPhish) {
            verdictBox.classList.add('phish');
            verdictTitle.textContent = '\u26a0\ufe0f ' + result.toUpperCase(); // Hi\u1ec3n th\u1ecb nh\u00e3n g\u1ed1c: PHISHING
            verdictText.textContent = `Score: ${confidence || 'N/A'}`;
            if (riskLevel) {
                verdictText.textContent += ` | Risk Level: ${riskLevel}`;
            }
        } else {
            verdictBox.classList.add('safe');
            verdictTitle.innerHTML = `<svg class="verdict-icon" width="24" height="24"><use href="#icon-safe"></use></svg> ${result.toUpperCase()}`; // Hi\u1ec3n th\u1ecb nh\u00e3n g\u1ed1c: BENIGN
            verdictText.textContent = `Score: ${confidence || 'N/A'}`;
        }

        let highlightedContent = content;
        if (Array.isArray(keywords) && keywords.length > 0) {
            const safeKeywords = keywords.map(k => k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
            const regex = new RegExp(`(${safeKeywords.join('|')})`, 'gi');
            highlightedContent = content.replace(regex, `<span class="keyword-highlight">$1</span>`);
        }
        
        highlightedEmail.innerHTML = highlightedContent.replace(/\n/g, '<br>');

        // Display detailed analysis
        let explanationHTML = '';
        
        if (detailedAnalysis) {
            // Xử lý markdown từ Gemini: chuyển **text** thành <strong>text</strong>
            let formattedAnalysis = detailedAnalysis
                .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>') // **bold** -> <strong>bold</strong>
                .replace(/\n/g, '<br>'); // Xuống dòng
            explanationHTML += `<div style="margin-bottom: 15px;"><strong>📊 Phân tích chi tiết:</strong><br><br>${formattedAnalysis}</div>`;
        }
        
        if (Array.isArray(keywords) && keywords.length > 0) {
            explanationHTML += `<div style="margin-bottom: 10px;"><strong>🔑 Từ khóa nguy hiểm:</strong> ${keywords.join(', ')}</div>`;
        }
        
        if (Array.isArray(recommendations) && recommendations.length > 0) {
            explanationHTML += `<div><strong>💡 Khuyến nghị:</strong><ul style="margin: 5px 0; padding-left: 20px;">`;
            recommendations.forEach(rec => {
                explanationHTML += `<li>${rec}</li>`;
            });
            explanationHTML += `</ul></div>`;
        }
        
        if (!explanationHTML) {
            explanationHTML = isPhish ? "Analyzed as phishing based on the general content pattern." : "No specific suspicious keywords were flagged.";
        }
        
        explanationContent.innerHTML = explanationHTML;
    }
});