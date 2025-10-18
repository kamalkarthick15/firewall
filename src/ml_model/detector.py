#detector.py

import pandas as pd
import logging
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import joblib
import os

class AnomalyDetector:
    def __init__(self, model_path, scaler_path):
        self.logger = logging.getLogger('AnomalyDetector')
        self.model = None
        self.scaler = None
        self.model_path = model_path
        self.scaler_path = scaler_path
    
    def train(self, dataframe, features, contamination=0.01):
        """
        Trains the Isolation Forest model on the provided data.
        
        Args:
            dataframe (pd.DataFrame): The DataFrame containing the training data.
            features (list): A list of feature names to use for training.
            contamination (float): The proportion of outliers in the data set.
        """
        if dataframe.empty:
            self.logger.error("Training data is empty. Cannot train model.")
            return False

        self.logger.info("Starting model training with Isolation Forest...")

        # Select and preprocess features
        X = dataframe[features]
        self.scaler = StandardScaler()
        X_scaled = self.scaler.fit_transform(X)

        # Train the Isolation Forest model
        self.model = IsolationForest(contamination=contamination, random_state=42)
        self.model.fit(X_scaled)
        
        self.logger.info("Model training completed successfully.")
        return True

    def predict(self, dataframe, features):
        """
        Predicts anomalies in a new DataFrame.
        
        Args:
            dataframe (pd.DataFrame): The DataFrame with new data to predict on.
            features (list): The list of features used for training.
            
        Returns:
            pd.DataFrame: The input DataFrame with an 'anomaly_score' and
                          'prediction' column (-1 for anomaly, 1 for normal).
        """
        if self.model is None or self.scaler is None:
            self.logger.error("Model has not been trained or loaded.")
            return None
        
        if dataframe.empty:
            return pd.DataFrame()

        # Preprocess and predict
        X = dataframe[features]
        X_scaled = self.scaler.transform(X)
        
        dataframe['anomaly_score'] = self.model.decision_function(X_scaled)
        dataframe['prediction'] = self.model.predict(X_scaled)
        
        self.logger.info(f"Anomaly detection complete for {len(dataframe)} sessions.")
        return dataframe

    def save_model(self):
        """Saves the trained model and scaler to disk."""
        if self.model is None or self.scaler is None:
            self.logger.warning("No model or scaler to save.")
            return
        
        os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
        joblib.dump(self.model, self.model_path)
        joblib.dump(self.scaler, self.scaler_path)
        self.logger.info(f"Model and scaler saved to {self.model_path} and {self.scaler_path}")
        
    def load_model(self):
        """Loads a trained model and scaler from disk."""
        if os.path.exists(self.model_path) and os.path.exists(self.scaler_path):
            self.model = joblib.load(self.model_path)
            self.scaler = joblib.load(self.scaler_path)
            self.logger.info("Model and scaler loaded successfully.")
            return True
        else:
            self.logger.warning("Model or scaler files not found. Training is required.")
            return False