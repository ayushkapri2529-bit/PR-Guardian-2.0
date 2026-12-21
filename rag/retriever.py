
from rag.knowledge_base import KnowledgeBase


class SecurityRetriever:

    def __init__(self):
        self.knowledge_base = KnowledgeBase()

    def retrieve_context(self, query):
        results = self.knowledge_base.search(query)

        documents = results.get("documents", [[]])[0]
        distances = results.get("distances", [[]])[0]

        relevant_documents = []

        for document, distance in zip(documents, distances):
            if distance < 1.1:
                relevant_documents.append(document)

        if not relevant_documents:
            return "No relevant security documentation found."

        return "\n\n".join(relevant_documents)



if __name__ == "__main__":
    retriever = SecurityRetriever()

    queries = [
        "How can I prevent SQL injection?",
        "How can I prevent command injection?",
        "Why should I avoid eval?",
        "How should I store passwords securely?"
    ]

    for query in queries:
        print("\nQuery:", query)
        print("-" * 50)
        print(retriever.retrieve_context(query))
