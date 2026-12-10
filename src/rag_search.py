import chromadb

# 1. Create a persistent ChromaDB database
client = chromadb.PersistentClient(
    path="./chroma_db"
)

# 2. Create or retrieve a collection
collection = client.get_or_create_collection(
    name="cybersecurity_knowledge"
)

# 3. Add cybersecurity knowledge
documents = [
    "Multiple failed login attempts may indicate a brute-force attack.",
    "Security analysts should investigate source IP, username, timestamps and login history.",
    "If an account is compromised, notify the security team and follow approved containment procedures.",
    "Incident investigation includes log collection, timeline reconstruction and evidence preservation.",
    "Security monitoring includes authentication failures, unusual access and privilege escalation."
]

ids = [
    "doc1",
    "doc2",
    "doc3",
    "doc4",
    "doc5"
]

collection.upsert(
    ids=ids,
    documents=documents
)

print("Cybersecurity knowledge added successfully!")

# 4. Ask a question
question = input("\nAsk a cybersecurity question: ")

# 5. Search for relevant knowledge
results = collection.query(
    query_texts=[question],
    n_results=3
)

# 6. Display retrieved information
print("\n===== RAG SEARCH RESULTS =====")

for result in results["documents"][0]:
    print("-", result)
