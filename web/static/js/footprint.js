import { apiFetch } from './session.js';

const inventoryAssets = [...document.querySelectorAll('.footprint-asset')];
function filterInventory() {
    const query = document.getElementById('footprint-search').value.toLowerCase();
    const confidence = document.getElementById('footprint-confidence').value;
    const review = document.getElementById('footprint-review').value;
    let count = 0;
    for (const asset of inventoryAssets) {
        asset.hidden = !asset.textContent.toLowerCase().includes(query) || !!confidence && asset.dataset.confidence !== confidence || !!review && asset.dataset.review !== review;
        if (!asset.hidden) count++;
    }
    document.getElementById('footprint-matched').textContent = `${count} of ${inventoryAssets.length} saved assets match. Attribution and analyst decisions are separate.`;
}
document.querySelectorAll('#footprint-search, #footprint-confidence, #footprint-review').forEach(input => input.addEventListener('input', filterInventory));
document.getElementById('footprint-clear')?.addEventListener('click', () => {
    for (const id of ['footprint-search', 'footprint-confidence', 'footprint-review']) document.getElementById(id).value = '';
    filterInventory();
});
if (document.getElementById('footprint-search')) filterInventory();

for (const form of document.querySelectorAll('.footprint-review')) {
    form.addEventListener('submit', async event => {
        event.preventDefault();
        const button = form.querySelector('button');
        const message = document.getElementById('action-message');
        button.disabled = true;
        try {
            const response = await apiFetch(`/api/footprint/${form.dataset.target}/assets/${form.dataset.asset}/review`, {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(Object.fromEntries(new FormData(form))),
            });
            const result = await response.json();
            if (!response.ok) throw new Error(result.error || 'Could not save decision.');
            window.location.reload();
        } catch (error) {
            message.textContent = error.message;
            message.hidden = false;
            message.scrollIntoView({ block: 'nearest' });
            button.disabled = false;
        }
    });
}
