import hashlib
import json
import time

# -------------------- Block Class --------------------
class Block:
    def __init__(self, index, timestamp, data, previous_hash):  # <-- double underscores
        self.index = index
        self.timestamp = timestamp
        self.data = data
        self.previous_hash = previous_hash
        self.hash = self.calculate_hash()

    def calculate_hash(self):
        """
        Calculate the SHA256 hash of the block content.
        Sorting keys ensures consistent hashing.
        """
        block_string = json.dumps({
            'index': self.index,
            'timestamp': self.timestamp,
            'data': self.data,
            'previous_hash': self.previous_hash
        }, sort_keys=True).encode()

        return hashlib.sha256(block_string).hexdigest()


# -------------------- Blockchain Class --------------------
class Blockchain:
    def __init__(self):  # <-- double underscores
        self.chain = [self.create_genesis_block()]  # Initialize with genesis block

    def create_genesis_block(self):
        """
        Create the first block in the chain with a default message.
        """
        return Block(0, time.time(), {"message": "Genesis Block"}, "0")

    def get_latest_block(self):
        """
        Get the last block in the chain.
        """
        return self.chain[-1]

    def add_block(self, data):
        """
        Create a new block with given data and add it to the chain.
        """
        latest_block = self.get_latest_block()
        new_block = Block(
            index=len(self.chain),
            timestamp=time.time(),
            data=data,
            previous_hash=latest_block.hash
        )
        self.chain.append(new_block)
        return new_block

    def is_chain_valid(self):
        """
        Validate the blockchain by checking hashes and previous_hash links.
        """
        for i in range(1, len(self.chain)):
            current = self.chain[i]
            previous = self.chain[i - 1]

            if current.hash != current.calculate_hash():
                return False
            if current.previous_hash != previous.hash:
                return False
        return True
