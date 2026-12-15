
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
    """Split long text into smaller overlapping chunks."""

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


def split_markdown_sections(text):
    """Split Markdown documents using level-two headings (##)."""

    sections = []

    current_title = "Introduction"
    current_lines = []

    for line in text.splitlines():

        if line.startswith("## "):

            previous_content = "\n".join(current_lines).strip()

            # Skip a title-only introduction
            if previous_content and any(
                item.strip() and not item.startswith("# ")
                for item in current_lines
            ):
                sections.append({
                    "title": current_title,
                    "text": previous_content
                })

            current_title = line[3:].strip()
            current_lines = [line]

        else:
            current_lines.append(line)

    # Save the final section
    final_content = "\n".join(current_lines).strip()

    if final_content and any(
        item.strip() and not item.startswith("# ")
        for item in current_lines
    ):
        sections.append({
            "title": current_title,
            "text": final_content
        })

    return sections


def load_markdown_documents():
    """Read Markdown files and create section-aware chunks."""

    documents = []

    for file_path in sorted(DATA_DIR.rglob("*.md")):

        text = file_path.read_text(encoding="utf-8")

        source = str(file_path.relative_to(PROJECT_DIR))

        source_id = (
            file_path.relative_to(PROJECT_DIR)
            .with_suffix("")
            .as_posix()
            .replace("/", "_")
        )

        sections = split_markdown_sections(text)

        for section_index, section in enumerate(sections):

            chunks = chunk_text(section["text"])

            for chunk_index, chunk in enumerate(chunks):

                documents.append({
                    "id": (
                        f"{source_id}_section_"
                        f"{section_index}_chunk_{chunk_index}"
                    ),
                    "text": chunk,
                    "source": source,
                    "section_title": section["title"],
                    "chunk_index": chunk_index
                })

    return documents


def ingest_documents():
    """Store section-aware chunks and remove outdated chunks."""

    documents = load_markdown_documents()

    if not documents:
        print("No Markdown documents found.")
        return

    # Remove the original hardcoded demo documents
    collection.delete(
        ids=["doc1", "doc2", "doc3", "doc4", "doc5"]
    )

    # Store the new document chunks
    collection.upsert(
        ids=[doc["id"] for doc in documents],
        documents=[doc["text"] for doc in documents],
       metadatas=[
    {
        "source": doc["source"],
        "section": doc["section_title"],
        "chunk_index": doc["chunk_index"]
    }
    for doc in documents
]
    )

    # Remove outdated chunks belonging to these source files
    sources = set(doc["source"] for doc in documents)

    for source in sources:

        existing = collection.get(
            where={"source": source}
        )

        existing_ids = set(existing["ids"])

        current_ids = {
            doc["id"]
            for doc in documents
            if doc["source"] == source
        }

        outdated_ids = existing_ids - current_ids

        if outdated_ids:
            collection.delete(ids=list(outdated_ids))

    print("\n===== DOCUMENT INGESTION REPORT =====")

    print("Documents folder:", DATA_DIR)
    print("Chunks loaded:", len(documents))
    print("Chunks stored:", collection.count())

    for doc in documents:

        print(
            f"Source: {doc['source']} | "
            f"Section: {doc['section_title']} | "
            f"Chunk: {doc['chunk_index']}"
        )


if __name__ == "__main__":
    ingest_documents()
