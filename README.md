# Android Malware Detection System (GA + SVM)
By: [Your Name/Roll Number]

## Project Overview
This project decompiles Android APKs using Androguard, extracts raw Dalvik bytecode permissions and API calls, and feeds them into a Machine Learning pipeline. 
- **Feature Selection:** Genetic Algorithm (reduced 241 features to 119)
- **Classification:** Support Vector Machine (Balanced Class Weights + Probabilities)
- **Accuracy:** 99%

## How to Run the Project
**Prerequisites:** Ensure Python 3.8+ is installed on your Windows machine and added to PATH.

**Method 1: The Easy Way (Windows)**
1. Double click the `RUN_PROJECT.bat` file.
2. It will automatically install the requirements and launch the web interface.
3. Click the local URL (http://127.0.0.1:7860) shown in the terminal.

**Method 2: Manual Terminal Execution**
1. Open terminal/command prompt in this folder.
2. Run: `pip install -r requirements.txt`
3. Run: `python app.py`

## Testing the System
Open the `Test_APKs` folder included in this drive. Upload either the Safe sample or the Malware sample into the web UI to view the confidence scores and behavior composition graphs.
