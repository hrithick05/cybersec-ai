import pandas as pd

from ml.train import _extract_features, load_real_dataset, map_label


def test_cicids_label_mapping_and_whitespace_columns():
    assert map_label("BENIGN") == "benign"
    assert map_label("DDoS") == "dos_ddos"
    assert map_label("PortScan") == "port_scan"
    assert map_label("Web Attack – Sql Injection") == "web_injection"
    assert map_label("SSH-Patator") == "brute_force"

    frame = pd.DataFrame({
        " Total Fwd Packets": [3],
        "Total Backward Packets": [2],
        "Total Length of Fwd Packets": [100],
        " Total Length of Bwd Packets": [50],
        " SYN Flag Count": [1],
        "ACK Flag Count": [4],
    })
    features = _extract_features(frame)
    assert features.iloc[0].to_dict() == {
        "packet_count": 5,
        "byte_count": 150,
        "syn_count": 1,
        "ack_count": 4,
    }


def test_real_dataset_loader_splits_by_filename(tmp_path):
    rows = pd.DataFrame({
        " Total Fwd Packets": [1, 2, 3, 4],
        "Total Backward Packets": [1, 1, 1, 1],
        "Total Length of Fwd Packets": [10, 20, 30, 40],
        " Total Length of Bwd Packets": [5, 5, 5, 5],
        " SYN Flag Count": [0, 0, 2, 3],
        " ACK Flag Count": [1, 1, 2, 2],
        " Label": ["BENIGN", "PortScan", "DDoS", "SSH-Patator"],
    })
    for name in ("Monday.csv", "Tuesday.csv", "Wednesday.csv"):
        rows.to_csv(tmp_path / name, index=False)

    result = load_real_dataset(tmp_path)
    assert result is not None
    assert result["split"].startswith("file holdout:")
    assert result["validation_split"].startswith("file validation:")
    assert len(result["x_train"][0]) == 6
    assert len(result["x_train"][0]) == len(result["feature_names"])
    assert len(result["x_validation"][0]) == 6
    assert len(result["x_test"][0]) == 6
    assert set(result["classes"]) == {"benign", "brute_force", "dos_ddos", "port_scan"}
