
async function api(url, options = {}) {
    const headers = { "Content-Type": "application/json" };
    if (options.method && options.method !== "GET") {
        headers["X-CSRF-Token"] =
            document.querySelector('meta[name="csrf-token"]').content;
    }
    const response = await fetch(url, {
        headers,
        ...options
    });

    const data = await response.json();

    if (!response.ok) {
        throw new Error(data.error || "Request failed");
    }

    return data;
}

function notify(message) {
    const box = document.getElementById("message");
    box.textContent = message;
    box.style.display = "block";

    setTimeout(() => {
        box.style.display = "none";
    }, 3000);
}

function escapeHTML(value) {
    return String(value).replace(/[&<>"']/g, c => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[c]);
}

async function loadDashboard() {
    try {
        const data = await api("/api/dashboard");

        document.getElementById("totalItems").textContent =
            data.total_items;

        document.getElementById("totalStock").textContent =
            data.total_stock;

        document.getElementById("lowStock").textContent =
            data.low_stock;

    } catch (error) {
        notify(error.message);
    }
}

async function loadMaterials() {
    try {
        const search = document.getElementById("search").value;

        const materials = await api(
            "/api/materials?search=" + encodeURIComponent(search)
        );

        const table = document.getElementById("materialsTable");

        if (materials.length === 0) {
            table.innerHTML =
                '<tr><td colspan="6">No materials found.</td></tr>';
            return;
        }

        table.innerHTML = materials.map(item => {
            const isLow = Number(item.quantity) <= Number(item.min_stock);

            return `
                <tr>
                    <td>${escapeHTML(item.name)}</td>
                    <td>${escapeHTML(item.category)}</td>
                    <td>${item.quantity} ${escapeHTML(item.unit)}</td>
                    <td>${item.min_stock} ${escapeHTML(item.unit)}</td>
                    <td>
                        <span class="${isLow ? "low" : "good"}">
                            ${isLow ? "Low Stock" : "In Stock"}
                        </span>
                    </td>
                    <td>${window.IS_ADMIN ? `
                        <button class="action"
                        onclick="openStock(${item.id}, 'IN')">Stock In</button>
                        <button class="action"
                        onclick="openStock(${item.id}, 'OUT')">Stock Out</button>
                        <button class="action delete"
                        onclick="deleteMaterial(${item.id})">Delete</button>
                    ` : "Read only"}</td>
                </tr>
            `;
        }).join("");

    } catch (error) {
        notify(error.message);
    }
}

function showAddForm() {
    document.getElementById("addModal").style.display = "flex";
}

function closeAddForm() {
    document.getElementById("addModal").style.display = "none";
}

document.getElementById("addForm").addEventListener("submit", async function(event) {
    event.preventDefault();

    const form = new FormData(this);
    const data = Object.fromEntries(form.entries());

    data.quantity = Number(data.quantity);
    data.min_stock = Number(data.min_stock);

    try {
        await api("/api/materials", {
            method: "POST",
            body: JSON.stringify(data)
        });

        this.reset();
        closeAddForm();
        await refreshAll();
        notify("Material added successfully!");

    } catch (error) {
        notify(error.message);
    }
});

let stockType = "IN";

function openStock(id, type) {
    stockType = type;

    document.getElementById("materialId").value = id;

    document.getElementById("stockHeading").textContent =
        type === "IN" ? "Add Stock" : "Remove Stock";

    document.getElementById("stockModal").style.display = "flex";
}

function closeStockForm() {
    document.getElementById("stockModal").style.display = "none";
}

document.getElementById("stockForm").addEventListener("submit", async function(event) {
    event.preventDefault();

    const form = new FormData(this);

    const data = {
        material_id: Number(form.get("material_id")),
        quantity: Number(form.get("quantity")),
        note: form.get("note"),
        type: stockType
    };

    try {
        await api("/api/stock", {
            method: "POST",
            body: JSON.stringify(data)
        });

        this.reset();
        closeStockForm();
        await refreshAll();
        notify("Stock updated successfully!");

    } catch (error) {
        notify(error.message);
    }
});

async function deleteMaterial(id) {
    if (!confirm("Are you sure you want to delete this material?")) {
        return;
    }

    try {
        await api("/api/materials/" + id, {
            method: "DELETE"
        });

        await refreshAll();
        notify("Material deleted successfully!");

    } catch (error) {
        notify(error.message);
    }
}

async function loadTransactions() {
    try {
        const rows = await api("/api/transactions");

        const table = document.getElementById("transactionsTable");

        if (rows.length === 0) {
            table.innerHTML =
                '<tr><td colspan="5">No transactions yet.</td></tr>';
            return;
        }

        table.innerHTML = rows.map(item => `
            <tr>
                <td>${escapeHTML(item.material_name)}</td>
                <td>${item.transaction_type === "IN" ? "Stock In" : "Stock Out"}</td>
                <td>${item.quantity}</td>
                <td>${escapeHTML(item.note || "-")}</td>
                <td>${escapeHTML(item.created_at)}</td>
            </tr>
        `).join("");

    } catch (error) {
        notify(error.message);
    }
}

async function loadUsers() {
    if (!window.IS_ADMIN) {
        return;
    }
    try {
        const users = await api("/api/users");
        const table = document.getElementById("usersTable");
        table.innerHTML = users.map(user => `
            <tr>
                <td>${escapeHTML(user.username)}</td>
                <td>${escapeHTML(user.email)}</td>
                <td>
                    <select aria-label="Role for ${escapeHTML(user.username)}"
                            onchange="updateUserRole(${user.id}, this.value)">
                        <option value="user" ${user.role === "user" ? "selected" : ""}>User</option>
                        <option value="admin" ${user.role === "admin" ? "selected" : ""}>Admin</option>
                    </select>
                </td>
                <td>${escapeHTML(user.created_at)}</td>
            </tr>
        `).join("");
    } catch (error) {
        notify(error.message);
    }
}

async function updateUserRole(userId, role) {
    try {
        await api(`/api/users/${userId}/role`, {
            method: "PATCH",
            body: JSON.stringify({ role })
        });
        await loadUsers();
        notify("User role updated successfully.");
    } catch (error) {
        await loadUsers();
        notify(error.message);
    }
}

async function refreshAll() {
    await Promise.all([
        loadDashboard(),
        loadMaterials(),
        loadTransactions(),
        loadUsers()
    ]);
}

document.addEventListener("DOMContentLoaded", refreshAll);
