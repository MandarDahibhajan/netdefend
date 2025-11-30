import shap
import joblib
import numpy as np

# ===============================
# 🔹 Load Model and Feature Names
# ===============================
MODEL_PATH = "rf_netdefend_model.pkl"
FEATURES_PATH = "features.txt"

# Load trained model
model = joblib.load(MODEL_PATH)

# Load list of feature names
with open(FEATURES_PATH, "r") as f:
    feature_names = [line.strip() for line in f.readlines()]

# Initialize SHAP explainer (optimized for tree models)
explainer = shap.TreeExplainer(model.named_steps["classifier"])



# =====================================
# 🔹 Function: Explain Intrusion Prediction
# =====================================
def explain(features):
    """
    Explain intrusion prediction using SHAP.

    Args:
        features (list): Input feature values for one network event.

    Returns:
        dict: Explanation results including feature importance and top contributor.
    """
    try:
        # Convert input to NumPy array
        data = np.array([features])

        # Model prediction
        prediction = int(model.predict(data)[0])

        # Compute SHAP values
        shap_values = explainer.shap_values(data)

        # For binary classifier, select the SHAP values of the "intrusion" class (index 1)
        if isinstance(shap_values, list):
            shap_values = shap_values[1]

        # Map each feature to its SHAP value
        feature_importance = {
            feature_names[i]: float(shap_values[0][i])
            for i in range(len(features))
        }

        # Sort by absolute impact (descending)
        sorted_importance = dict(
            sorted(feature_importance.items(), key=lambda x: abs(x[1]), reverse=True)
        )

        # Identify the top contributing feature
        top_feature = max(sorted_importance, key=lambda x: abs(sorted_importance[x]))

        # Return a clean JSON-like dictionary
        return {
            "prediction": prediction,
            "prediction_explanation": sorted_importance,
            "top_feature": top_feature
        }

    except Exception as e:
        return {"error": str(e)}

