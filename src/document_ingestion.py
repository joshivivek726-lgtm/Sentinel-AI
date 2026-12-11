from pathlib import Path
import chromadb


# 1. Locate the project directory
PROJECT_DIR = Path(__file__).resolve().parent.parent

# 2. Locate the cybersecurity documents folder
DATA_DIR = PROJECT_DIR / "data" / "cybersecurity"

# 3. Connect to the persistent ChromaDB database
client = chromadb.PersistentClient(
    path=str(PROJECT_DIR / "chroma_db")
)

# 4. Create or retrieve the RAG knowledge collection
collection = client.get_or_create_collection(
    name="cybersecurity_knowledge"
)


def chunk_text(text, chunk_size=700, overlap=100):
    """Split text into smaller overlapping chunks."""

    if chunk_size <= 0 or overlap < 0 or overlap >= chunk_size:
        raise ValueError("Invalid chunk size or overlap.")

    chunks = []
    start = 0

    while start < len(text):
        end = start + chunk_size
        chunk = text[start:end].strip()

        if chunk:
            chunks.append(chunk)

        start += chunk_size - overlap

    return chunks


def load_markdown_documents():
    """Read all Markdown files from the cybersecurity folder."""

    documents = []

    for file_path in sorted(DATA_DIR.rglob("*.md")):
        text = file_path.read_text(encoding="utf-8")
        chunks = chunk_text(text)

        for index, chunk in enumerate(chunks):
            documents.append({
                "id": f"{file_path.stem}_{index}",
                "text": chunk,
                "source": str(file_path.relative_to(PROJECT_DIR)),
                "chunk_index": index
            })

    return documents


def ingest_documents():
    """Store document chunks and metadata in ChromaDB."""

    documents = load_markdown_documents()

    if not documents:
        print("No Markdown documents found.")
        return

    # Remove the five original hardcoded demo documents
    collection.delete(
        ids=["doc1", "doc2", "doc3", "doc4", "doc5"]
    )

    # Store the Markdown document chunks
    collection.upsert(
        ids=[doc["id"] for doc in documents],
        documents=[doc["text"] for doc in documents],
        metadatas=[
            {
                "source": doc["source"],
                "chunk_index": doc["chunk_index"]
            }
            for doc in documents
        ]
    )

    print("\n===== DOCUMENT INGESTION REPORT =====")
    print("Documents folder:", DATA_DIR)
    print("Chunks loaded:", len(documents))
    print("Chunks stored:", collection.count())

    for doc in documents:
        print(
            f"Source: {doc['source']} | "
            f"Chunk: {doc['chunk_index']}"
        )


if __name__ == "__main__":
    ingest_documents()
