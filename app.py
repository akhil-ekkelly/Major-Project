import gradio as gr
import joblib
import numpy as np
import pandas as pd
import zipfile
from androguard.core.apk import APK
from matplotlib.figure import Figure
import warnings

warnings.filterwarnings('ignore')

# --- 1. LOAD MODELS & HEADERS ---
print("Initializing Android Malware Detection System...")
try:
    model = joblib.load('malware_svm_model.pkl')
    selected_features = joblib.load('ga_selected_features.pkl')
    tuandromd_headers = pd.read_csv('TUANDROMD.csv', nrows=0).columns[:-1].tolist()
    print("✅ Model, Feature Map, and Headers loaded successfully!")
except FileNotFoundError as e:
    print(f"❌ Error loading dependencies: {e}")

# --- 2. CORE LOGIC & EXTRACTION ---
def extract_features_from_apk(apk_path):
    print(f"\nAnalyzing APK: {apk_path}...")
    try:
        a = APK(apk_path)
        raw_permissions = a.get_permissions()
        app_permissions = set([p.split('.')[-1] for p in raw_permissions])

        dex_bytes = b""
        with zipfile.ZipFile(apk_path, 'r') as z:
            for filename in z.namelist():
                if filename.startswith('classes') and filename.endswith('.dex'):
                    dex_bytes += z.read(filename)

        feature_vector = []
        for expected_feature in tuandromd_headers:
            if expected_feature in app_permissions:
                feature_vector.append(1)
            elif "->" in expected_feature:
                class_part, method_part = expected_feature.split("->")
                if class_part.encode('utf-8') in dex_bytes and method_part.encode('utf-8') in dex_bytes:
                    feature_vector.append(1)
                else:
                    feature_vector.append(0)
            else:
                feature_vector.append(0)

        return np.array([feature_vector])
    except Exception as e:
        print(f"Extraction Error: {e}")
        return np.zeros((1, len(tuandromd_headers)))

def generate_visuals(raw_vector, optimized_vector):
    """Generates Matplotlib figures for the Gradio UI"""
    # 1. Feature Funnel Bar Chart
    fig_bar = Figure(figsize=(6, 4))
    ax_bar = fig_bar.subplots()
    categories = ['Total DB\nFeatures', 'GA Optimized\nFeatures', 'Triggered\nBy This APK']
    values = [len(tuandromd_headers), len(selected_features), int(np.sum(optimized_vector))]
    bars = ax_bar.bar(categories, values, color=['#95a5a6', '#3498db', '#e74c3c'])
    ax_bar.set_title("Behavioral Analysis Funnel", fontsize=12, fontweight='bold')
    ax_bar.set_ylabel("Number of Features")
    
    # Add value labels on top of bars
    for bar in bars:
        yval = bar.get_height()
        ax_bar.text(bar.get_x() + bar.get_width()/2.0, yval + 2, int(yval), ha='center', va='bottom', fontweight='bold')

    # 2. Triggered Behaviors Pie Chart
    # Figure out which specific headers were triggered
    triggered_indices = np.where(optimized_vector[0] == 1)[0]
    triggered_names = [tuandromd_headers[selected_features[i]] for i in triggered_indices]
    
    perms_count = sum(1 for name in triggered_names if "->" not in name)
    apis_count = len(triggered_names) - perms_count

    fig_pie = Figure(figsize=(6, 4))
    ax_pie = fig_pie.subplots()
    
    if perms_count > 0 or apis_count > 0:
        ax_pie.pie([perms_count, apis_count], labels=['Permissions', 'Hidden API Calls'], 
                   autopct='%1.1f%%', startangle=90, colors=['#f39c12', '#9b59b6'], 
                   wedgeprops={'edgecolor': 'white'})
        ax_pie.set_title("Composition of Triggered Behaviors", fontsize=12, fontweight='bold')
    else:
        # If it's a completely blank/safe app with zero tracked behaviors
        ax_pie.text(0.5, 0.5, "No Tracked Behaviors Found", ha='center', va='center', fontsize=12)
        ax_pie.axis('off')

    fig_bar.tight_layout()
    fig_pie.tight_layout()
    return fig_bar, fig_pie

def analyze_apk(apk_file, strictness_threshold):
    if apk_file is None:
        return "Please upload an APK file.", None, None
    
    # 1. Extract and map features
    raw_features = extract_features_from_apk(apk_file.name)
    optimized_features = raw_features[:, selected_features]
    
    # 2. Get granular probabilities instead of the rigid 50/50 prediction
    probabilities = model.predict_proba(optimized_features)[0] 
    safe_prob = probabilities[0] * 100
    malware_prob = probabilities[1] * 100
    
    # 3. Apply Custom User-Defined Threshold
    if malware_prob >= strictness_threshold:
        result_text = f"🚨 MALWARE DETECTED 🚨\nMalware Confidence: {malware_prob:.2f}%\n(Exceeds your {strictness_threshold}% strictness threshold)"
    else:
        result_text = f"✅ SAFE (Goodware) ✅\nSafe Confidence: {safe_prob:.2f}%\n(Malware probability of {malware_prob:.2f}% is below the {strictness_threshold}% threshold)"
        
    # 4. Generate visual graphs
    fig_bar, fig_pie = generate_visuals(raw_features, optimized_features)
        
    return result_text, fig_bar, fig_pie

# --- 3. GRADIO USER INTERFACE ---
with gr.Blocks(theme=gr.themes.Soft()) as interface:
    gr.Markdown(
        """
        # 🛡️ Android Malware Detection System V2
        **Powered by a Genetic Algorithm and Cost-Sensitive Support Vector Machine.**
        """
    )
    
    with gr.Row():
        with gr.Column(scale=1):
            apk_input = gr.File(label="Upload Android APK (.apk)", file_types=[".apk"])
            
            # THE NEW THRESHOLD SLIDER
            strictness_slider = gr.Slider(
                minimum=5, 
                maximum=95, 
                value=50, 
                step=5, 
                label="Security Strictness Threshold (%)", 
                info="Lower % = Stricter security. Catches stealthy malware, but increases false alarms."
            )
            
            scan_btn = gr.Button("Scan APK", variant="primary", size="lg")
            status_output = gr.Textbox(label="Scan Result", lines=3)
            
        with gr.Column(scale=2):
            with gr.Row():
                bar_output = gr.Plot(label="Threat Funnel")
                pie_output = gr.Plot(label="Behavior Composition")
            
    # Connect the slider input to the backend function
    scan_btn.click(fn=analyze_apk, inputs=[apk_input, strictness_slider], outputs=[status_output, bar_output, pie_output])

if __name__ == "__main__":
    interface.launch(share=True)