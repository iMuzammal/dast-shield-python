const printDocsBtn = document.getElementById('printDocsBtn');
if (printDocsBtn) {
  printDocsBtn.addEventListener('click', () => {
    window.print();
  });
}
