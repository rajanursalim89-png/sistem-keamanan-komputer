document.getElementById('uploadForm').addEventListener('submit', function(e) {
    const fileInput = document.getElementById('fileInput');
    if (fileInput.files.length === 0) {
        alert("Pilih file terlebih dahulu!");
        e.preventDefault();
    } else {
        console.log("File sedang dienkripsi dan diupload...");
    }
});