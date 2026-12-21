
import chromadb
from chromadb.utils import embedding_functions


class KnowledgeBase:

    def __init__(self):
        self.client = chromadb.PersistentClient(
            path="data/chroma_db"
        )

        self.embedding_function = (
            embedding_functions.DefaultEmbeddingFunction()
        )

        self.collection = self.client.get_or_create_collection(
            name="security_knowledge",
            embedding_function=self.embedding_function
        )

    def add_documents(self, documents, ids):
        self.collection.upsert(
            documents=documents,
            ids=ids
        )

    def search(self, query, n_results=1):
        return self.collection.query(
            query_texts=[query],
            n_results=n_results
        )
