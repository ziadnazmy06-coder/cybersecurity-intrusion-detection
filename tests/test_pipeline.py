from pathlib import Path
import pandas as pd
import pytest
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import GaussianNB
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.svm import LinearSVC
from sklearn.tree import DecisionTreeClassifier


ROOT = Path(__file__).resolve().parent.parent
DATA_PATH = ROOT / "cybersecurity_intrusion_data.csv"

SELECTED_FEATURES = [
    "protocol_type",
    "session_duration",
    "encryption_used",
    "ip_reputation_score",
    "browser_type",
    "high_failed_logins",
    "packet_to_duration_ratio",
]


@pytest.fixture(scope="module")
def prepared_pipeline():
    df = pd.read_csv(DATA_PATH)
    df["encryption_used"] = df["encryption_used"].fillna(df["encryption_used"].mode()[0])
    df["high_failed_logins"] = (df["failed_logins"] > 1).astype(int)
    df["packet_to_duration_ratio"] = df["network_packet_size"] / (df["session_duration"] + 1e-5)

    encoders = {}
    for col in ("protocol_type", "encryption_used", "browser_type"):
        le = LabelEncoder()
        df[col] = le.fit_transform(df[col])
        encoders[col] = le

    scaler = StandardScaler()
    scale_cols = ["network_packet_size", "session_duration", "packet_to_duration_ratio"]
    df[scale_cols] = scaler.fit_transform(df[scale_cols])

    x = df[SELECTED_FEATURES].copy()
    y = df["attack_detected"]
    x_train, x_test, y_train, y_test = train_test_split(x, y, test_size=0.3, random_state=1)

    models = {
        "Decision Tree": DecisionTreeClassifier(max_depth=3).fit(x_train, y_train),
        "Naive Bayes": GaussianNB().fit(x_train, y_train),
        "Logistic Regression": LogisticRegression(max_iter=1000, random_state=1).fit(x_train, y_train),
        "Linear SVM": LinearSVC(max_iter=5000, random_state=1).fit(x_train, y_train),
    }
    return {
        "raw_df": pd.read_csv(DATA_PATH),
        "x_train": x_train,
        "x_test": x_test,
        "y_train": y_train,
        "y_test": y_test,
        "encoders": encoders,
        "scaler": scaler,
        "models": models,
    }


def _encode_sample(pipeline, proto, enc, brw, packet_size, duration, ip_rep, failed_logins):
    ratio = packet_size / (duration + 1e-5)
    high_failed = int(failed_logins > 1)
    scale_df = pd.DataFrame(
        [[packet_size, duration, ratio]],
        columns=["network_packet_size", "session_duration", "packet_to_duration_ratio"],
    )
    scaled = pipeline["scaler"].transform(scale_df)[0]
    row = {
        "protocol_type": pipeline["encoders"]["protocol_type"].transform([proto])[0],
        "session_duration": scaled[1],
        "encryption_used": pipeline["encoders"]["encryption_used"].transform([enc])[0],
        "ip_reputation_score": ip_rep,
        "browser_type": pipeline["encoders"]["browser_type"].transform([brw])[0],
        "high_failed_logins": high_failed,
        "packet_to_duration_ratio": scaled[2],
    }
    return pd.DataFrame([row])[SELECTED_FEATURES]


def test_dataset_schema_and_size(prepared_pipeline):
    raw_df = prepared_pipeline["raw_df"]
    assert raw_df.shape == (9537, 11)
    assert set(raw_df["attack_detected"].unique()) == {0, 1}
    assert raw_df["encryption_used"].isnull().sum() > 0


def test_train_test_split_dimensions(prepared_pipeline):
    assert len(prepared_pipeline["x_train"]) == 6675
    assert len(prepared_pipeline["x_test"]) == 2862
    assert list(prepared_pipeline["x_train"].columns) == SELECTED_FEATURES


@pytest.mark.parametrize(
    "model_name,min_acc",
    [
        ("Decision Tree", 0.65),
        ("Naive Bayes", 0.64),
        ("Logistic Regression", 0.62),
        ("Linear SVM", 0.62),
    ],
)
def test_model_accuracy_baselines(prepared_pipeline, model_name, min_acc):
    mdl = prepared_pipeline["models"][model_name]
    preds = mdl.predict(prepared_pipeline["x_test"])
    acc = accuracy_score(prepared_pipeline["y_test"], preds)
    assert acc >= min_acc
    assert set(preds).issubset({0, 1})


def test_normal_and_attack_scenarios(prepared_pipeline):
    normal_row = _encode_sample(prepared_pipeline, "TCP", "AES", "Chrome", 450, 900.0, 0.15, 0)
    attack_row = _encode_sample(prepared_pipeline, "TCP", "DES", "Unknown", 950, 120.0, 0.85, 5)

    lr = prepared_pipeline["models"]["Logistic Regression"]
    assert int(lr.predict(normal_row)[0]) == 0
    assert int(lr.predict(attack_row)[0]) == 1
