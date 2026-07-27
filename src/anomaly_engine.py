import pandas as pd
from sklearn.ensemble import IsolationForest

def analyze_logs(file_path):
    df = pd.read_csv(file_path)
    features = df[['destination_port', 'bytes_transferred', 'failed_logins']]
    
    model = IsolationForest(contamination=0.2, random_state=42)
    df['anomaly_score'] = model.fit_predict(features)
    
    df['is_threat'] = df['anomaly_score'].apply(lambda x: 'AMENAZA' if x == -1 else 'NORMAL')
    return df

if __name__ == "__main__":
    results = analyze_logs("data/security_logs.csv")
    print(results[['timestamp', 'source_ip', 'bytes_transferred', 'failed_logins', 'is_threat']])
