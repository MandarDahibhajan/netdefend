import os
import pandas as pd
import numpy as np
import joblib
from tqdm import tqdm
import time
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, accuracy_score
from sklearn.pipeline import Pipeline
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler, OneHotEncoder, LabelEncoder
import warnings

warnings.filterwarnings("ignore")

# Configuration
DATA_DIR = r"C:\Users\Mandar\netdefend\netdefend_software\MachineLearningCSV"

MODEL_PATH = "rf_netdefend_model.pkl"
FEATURES_PATH = "features.txt"
CLASSES_PATH = "classes.txt"
TEST_SIZE = 0.2
RANDOM_STATE = 42
N_TREES = 200

# Load CSVs
print("[INFO] Loading CSV files from:", DATA_DIR)
dfs = []
for fname in sorted(os.listdir(DATA_DIR)):
    if fname.endswith(".csv"):
        path = os.path.join(DATA_DIR, fname)
        df = pd.read_csv(path)
        dfs.append(df)
        print(f"  -> Loaded {fname} ({df.shape[0]} rows)")

if not dfs:
    raise FileNotFoundError("No CSV files found in MachineLearningCSV folder.")

data = pd.concat(dfs, ignore_index=True)
print(f"[INFO] Combined shape: {data.shape}")

# Keep spaces in column names (match backend)
data.columns = data.columns.str.strip()

# Detect target column
target_col = None
for col in data.columns:
    if col.lower() in ("label", "attack", "target", "class"):
        target_col = col
        break

if not target_col:
    raise ValueError("No target column found. Rename your target to 'Label' or specify manually.")

print(f"[INFO] Target column detected: {target_col}")

# Split features and target
X = data.drop(columns=[target_col])
y = data[target_col]

# Numeric cleanup
numeric_cols = X.select_dtypes(include=["number"]).columns.tolist()
X[numeric_cols] = X[numeric_cols].replace([np.inf, -np.inf], np.nan)

# Encode target if needed
label_enc = None
if y.dtype == object or y.dtype.name == "category":
    label_enc = LabelEncoder()
    y = label_enc.fit_transform(y)
    classes = label_enc.classes_.tolist()
else:
    classes = sorted(pd.unique(y).tolist())

print(f"[INFO] Classes detected: {classes}")

# Preprocessing pipelines
numeric_cols = X.select_dtypes(include=["number"]).columns.tolist()
categorical_cols = X.select_dtypes(exclude=["number"]).columns.tolist()

num_pipe = Pipeline([
    ("imputer", SimpleImputer(strategy="median")),
    ("scaler", StandardScaler())
])

cat_pipe = Pipeline([
    ("imputer", SimpleImputer(strategy="most_frequent")),
    ("onehot", OneHotEncoder(handle_unknown="ignore", sparse_output=False))
])

preprocess = ColumnTransformer([
    ("num", num_pipe, numeric_cols),
    ("cat", cat_pipe, categorical_cols)
])

# Classifier with warm_start for incremental training
rf = RandomForestClassifier(
    n_estimators=1,     # start with 1; we will grow to N_TREES
    random_state=RANDOM_STATE,
    n_jobs=-1,
    class_weight="balanced",
    warm_start=True
)

# Train/test split
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=TEST_SIZE, random_state=RANDOM_STATE, stratify=y
)

print(f"[INFO] Training set: {X_train.shape}, Test set: {X_test.shape}")

# ---------------- Fit preprocessor first ----------------
print("[INFO] Fitting preprocessor...")
preprocess.fit(X_train)                       # fit transformers
X_train_trans = preprocess.transform(X_train) # transformed training features
X_test_trans = preprocess.transform(X_test)   # transform test for later eval
print("[INFO] Preprocessor fitted. Transformed shapes:", X_train_trans.shape, X_test_trans.shape)

# ---------------- Incremental training with progress ----------------
print("[INFO] Training RandomForest with warm_start...")
for n in tqdm(range(1, N_TREES + 1), desc="Training Progress", ncols=100):
    rf.n_estimators = n
    # fit on transformed data — warm_start=True makes estimator add trees instead of restarting
    rf.fit(X_train_trans, y_train)

# ---------------- Build final pipeline (preprocessor is already fitted) ----------------
model = Pipeline([
    ("preprocessor", preprocess),  # already fitted
    ("classifier", rf)             # already fitted
])

print("[INFO] Model pipeline assembled.")

# ---------------- Evaluate ----------------
y_pred = model.predict(X_test)  # pipeline will call preprocess.transform(X_test) internally (preprocessor fitted)
acc = accuracy_score(y_test, y_pred)
print("\n[RESULT] Accuracy:", round(acc, 4))
print(classification_report(y_test, y_pred))

# ---------------- Save model ----------------
joblib.dump(model, MODEL_PATH)
print(f"[SAVE] Model saved to {MODEL_PATH}")

# ---------------- Save features ----------------
try:
    feature_names = model.named_steps["preprocessor"].get_feature_names_out()
    feature_names = [f.replace("num__", "").replace("cat__", "") for f in feature_names]
except Exception:
    feature_names = X.columns.tolist()

with open(FEATURES_PATH, "w", encoding="utf-8") as f:
    f.write("\n".join(feature_names))

# ---------------- Save classes ----------------
with open(CLASSES_PATH, "w", encoding="utf-8") as f:
    f.write("\n".join(map(str, classes)))

print(f"[SAVE] Features -> {FEATURES_PATH}")
print(f"[SAVE] Classes -> {CLASSES_PATH}")
print("[DONE] Training completed successfully.")
