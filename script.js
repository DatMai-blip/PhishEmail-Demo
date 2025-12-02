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
    const BERT_MODEL_URL = 'http://localhost:8501/v1/models/phishing_model:predict';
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
            console.log("Attempting analysis with BERT model...");
            const response = await fetch(BERT_MODEL_URL, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ instances: [emailContent] })
            });

            if (!response.ok) throw new Error(`HTTP error! Status: ${response.status}`);

            const bertData = await response.json();
            const prediction = bertData.predictions[0][0];
            const result = prediction === 1 ? 'phishing' : 'safe';
            console.log("BERT model successful. Result:", result);
            displayResult(result, emailContent, [], 'High (BERT)');

        } catch (bertError) {
            console.warn("BERT model failed:", bertError.message, "Falling back to Gemini API...");
            try {
                const geminiResponse = await fetch(GEMINI_API_URL, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ email: emailContent })
                });

                if (!geminiResponse.ok) throw new Error(`HTTP error! Status: ${geminiResponse.status}.`);

                const geminiData = JSON.parse(await geminiResponse.text());
                console.log("Gemini API successful. Result:", geminiData.result);
                displayResult(geminiData.result, emailContent, geminiData.keywords || [], `Medium`);

            } catch (geminiError) {
                console.error("Gemini API also failed:", geminiError.message);
                alert("Both analysis models are currently unavailable. Defaulting to a 'safe' result.");
                displayResult('safe', emailContent, [], 'N/A');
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

    function displayResult(result, content, keywords, confidence) {
        resultSection.classList.remove('hidden');
        loadingSpinner.classList.add('hidden'); // Ensure spinner is hidden

        const isPhish = result.toLowerCase() === 'phishing';
        verdictBox.className = 'verdict'; // Reset classes
        
        if (isPhish) {
            verdictBox.classList.add('phish');
            verdictTitle.textContent = '⚠️ LIKELY PHISHING';
            verdictText.textContent = `Confidence: ${confidence || 'Medium'}`;
        } else {
            verdictBox.classList.add('safe');
            verdictTitle.innerHTML = `<svg class="verdict-icon" width="24" height="24"><use href="#icon-safe"></use></svg> LIKELY SAFE`;
            verdictText.textContent = `Confidence: ${confidence || 'Medium'}`;
        }

        let highlightedContent = content;
        if (Array.isArray(keywords) && keywords.length > 0) {
            const safeKeywords = keywords.map(k => k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
            const regex = new RegExp(`(${safeKeywords.join('|')})`, 'gi');
            highlightedContent = content.replace(regex, `<span class="keyword-highlight">$1</span>`);
            explanationContent.textContent = `Suspicious keywords found: ${keywords.join(', ')}`;
        } else {
            explanationContent.textContent = isPhish ? "Analyzed as phishing based on the general content pattern." : "No specific suspicious keywords were flagged.";
        }
        
        highlightedEmail.innerHTML = highlightedContent.replace(/\n/g, '<br>');
    }
});