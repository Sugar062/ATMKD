# Local Qwen3-1.7B QLoRA

This optional provider loads the Hugging Face base checkpoint plus the PEFT LoRA adapter directly in the Analyzer process. It uses the existing `AIAnalyzer` interface, repository system prompt, AI Input envelope, allowlisted egress projection, Knowledge retrieval check, and AI Output 1.1 validator. Import/replay and live-saved assessments use the same provider registry.

## Windows development

Install CUDA-compatible PyTorch for the machine, then install `requirements-ai-local.txt` in that same Python environment. Set the paths for the current PowerShell session:

```powershell
$env:SECURE_WAVE_QWEN_BASE_MODEL = 'D:\models\Qwen3-1.7B'
$env:SECURE_WAVE_QWEN_ADAPTER = 'D:\models\qwen3-1.7b-qlora\adapter'
$env:SECURE_WAVE_QWEN_MAX_NEW_TOKENS = '1024'
python app.py
```

In the app, open **Settings → Enable Local Qwen QLoRA** and approve the local provider summary. Then import a permitted PCAP/PCAPNG and use **Analyze with AI**, or select a saved assessment in **Assessment History → Saved Assessments → Analyze with AI**. The model loads on the first analysis. CUDA, BF16 support, model files and adapter files are checked at runtime. Failed loads, invalid JSON, and contract-validation failures are surfaced as errors; the validator is not relaxed.

## Ubuntu 24.04 deployment

Copy the base model directory and adapter directory to a private local disk on Ubuntu. Keep the base model and adapter separate; the adapter alone is not a complete model. Install the application's Ubuntu dependencies, a CUDA-enabled PyTorch build, then `requirements-ai-local.txt` in the same virtual environment. Set the three `SECURE_WAVE_QWEN_*` variables in the desktop launcher's environment or a user-owned environment file read by that launcher. Example:

```bash
export SECURE_WAVE_QWEN_BASE_MODEL="$HOME/models/Qwen3-1.7B"
export SECURE_WAVE_QWEN_ADAPTER="$HOME/models/qwen3-1.7b-qlora/adapter"
export SECURE_WAVE_QWEN_MAX_NEW_TOKENS=1024
bash scripts/run_ubuntu.sh
```

Open **Settings → Enable Local Qwen QLoRA**, then use the normal import/replay or live-saved workflow. Start with a short permitted live capture through **Wi-Fi Scanner → Start Assessment**. After the assessment has been saved and displays **AI Input Ready**, use **Assessment History → Saved Assessments → Analyze with AI**. Confirm that the adapter loaded and that the result's Assessment ID and evidence references pass the application validator. The TP-Link TL-WN722N must be a supported USB revision/driver and be selected as the capture interface. Do not run the GUI as root. The direct Transformers provider has no HTTP endpoint; model and adapter paths are configured locally. If serving through an OpenAI-compatible inference server instead, use the existing **Settings** endpoint/model/protocol fields and follow that server's LoRA-serving configuration.

Live hardware is not verified by Windows replay or synthetic fixtures. Verify the Ubuntu driver, adapter reception, Beacon capture, saved-assessment replay, and output validator on the actual TL-WN722N before describing hardware operation as accepted.
