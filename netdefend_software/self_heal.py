# self_heal.py
# This module handles the Self-Healing logic for NetDefend IoT.
# It automatically takes corrective action when an intrusion is detected.

import time

class SelfHealing:
    def __init__(self):
        # Initialize a log to store all actions performed by the self-healing module
        self.actions_log = []

    def take_action(self, packet, prediction, shap_values=None):
        """
        Function to decide and perform self-healing action based on ML prediction.
        
        Parameters:
        - packet : dict -> Incoming network packet information (e.g., src_ip, dest_ip)
        - prediction : str -> Output from ML model ('Intrusion' or 'Normal')
        - shap_values : dict -> Optional XAI information indicating important features
        
        Returns:
        - action_taken : str -> Description of the action performed
        """
        
        action_taken = None  # Initialize action description

        # If ML predicts intrusion
        if prediction == 'Intrusion':
            # Example action: Block source IP if available
            if packet.get('src_ip'):
                action_taken = f"Blocked IP: {packet['src_ip']}"
            else:
                # If no IP, reset connection or take generic action
                action_taken = "Connection reset for suspicious packet"
            
            # Include SHAP/XAI info for transparency (optional)
            if shap_values:
                action_taken += f" | Important features: {shap_values}"
            
            # Log this action for future reference or dashboard display
            self.actions_log.append(action_taken)
            
            # Print to console (or could be logged to file/dashboard)
            print(f"[SELF-HEAL] Action taken: {action_taken}")
            return action_taken

        else:
            # If prediction is 'Normal', no action is needed
            action_taken = "No action needed. Packet is safe."
            print(f"[SELF-HEAL] {action_taken}")
            return action_taken

    def get_log(self):
        """
        Returns the log of all actions taken by the Self-Healing module.
        Useful for dashboard or auditing.
        """
        return self.actions_log
