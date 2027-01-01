"use strict";

const form = document.getElementById("search-form");
const input = document.getElementById("domain");
const submit = document.getElementById("submit");
const refresh = document.getElementById("refresh");
const status = document.getElementById("status");
const error = document.getElementById("error");
const list = document.getElementById("saved-domains");
const result = document.getElementById("result");
const resultDomain = document.getElementById("result-domain");
const resultJson = document.getElementById("result-json");
const resultMeta = document.getElementById("result-meta");
const resultGroups = document.getElementById("result-groups");
let tlds = new Set();
let domains = new Set();
let ready = false;
let busy = false;
let viewing = 0;
let currentView = "research";

function domainValue() {
    return input.value.trim().toLowerCase().replace(/\.+$/, "");
}

function validate() {
    const domain = domainValue();
    const labels = domain.split(".");
    const labelPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
    let message = "";
    if (!domain || labels.length !== 2 || !labels.every(label => labelPattern.test(label))) {
        message = "Enter a domain with two valid ASCII or punycode labels, such as 4n6ir.com.";
    } else if (!tlds.has(labels[1])) {
        message = "The domain must end in a valid TLD.";
    } else if (domains.has(domain)) {
        message = "This domain is already saved. Select it below to view the result.";
    }
    input.setCustomValidity(message);
    submit.disabled = !ready || busy || Boolean(message);
    document.getElementById("domain-hint").textContent = domain && message ? message :
        "Saved domains cannot be submitted again until the feeds refresh.";
    return domain;
}

async function request(url, options = {}) {
    let response;
    try {
        response = await fetch(url, {cache: "no-store", ...options});
    } catch {
        throw new Error("Unable to reach the site. Check your connection and reload the page.");
    }
    if (response.redirected) {
        throw new Error("Your session has expired. Reload the page to sign in again.");
    }
    if (!(response.headers.get("content-type") || "").includes("application/json")) {
        throw new Error("The request could not be completed. Reload the page to check your session.");
    }
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || "The request failed. Please try again.");
    return payload;
}

function element(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
}

function highlightedDomain(domain, sld, permutation) {
    const node = element("span", "match-domain");
    const dot = domain.lastIndexOf(".");
    const name = dot < 0 ? domain : domain.slice(0, dot);
    const lower = name.toLowerCase();
    const exact = lower.includes(sld);
    const term = exact ? sld : permutation;
    let offset = 0;
    let index = term ? lower.indexOf(term, offset) : -1;
    while (index !== -1) {
        node.append(name.slice(offset, index));
        node.append(element("mark", exact ? "match-exact" : "match-variation", name.slice(index, index + term.length)));
        offset = index + term.length;
        index = lower.indexOf(term, offset);
    }
    node.append(name.slice(offset), dot < 0 ? "" : domain.slice(dot));
    return node;
}

function matchList(section, sld, permutation = "") {
    const content = document.createDocumentFragment();
    if (section.matches_omitted) {
        content.append(element("p", "match-note", `${section.count} matches. The domain list was omitted because it exceeds the 42-match limit.`));
        return content;
    }
    if (!section.matches.length) {
        content.append(element("p", "match-note", "No matches."));
        return content;
    }
    const list = element("ol", "match-list");
    const rows = [...section.matches].sort((left, right) => left.domain < right.domain ? -1 : left.domain > right.domain ? 1 : 0);
    for (const entry of rows) {
        const row = document.createElement("li");
        row.append(highlightedDomain(entry.domain, sld, permutation));
        const tags = element("div", "match-tags");
        for (const [flag, label] of [["new", "New"], ["expired", "Expired"], ["malware", "Malware"]]) {
            if (entry[flag]) tags.append(element("span", `match-tag ${flag}`, label));
        }
        if (tags.hasChildNodes()) row.append(tags);
        list.append(row);
    }
    content.append(list);
    return content;
}

function matchGroup(title, count, kind, open = false) {
    const group = element("details", `match-group ${kind}`);
    group.open = open;
    group.append(element("summary", "", `${title} - ${count}`));
    return group;
}

function renderResult(domain, payload) {
    const sld = domain.split(".")[0];
    const matches = payload.matches;
    const groups = document.createDocumentFragment();
    for (const [key, title] of [
        ["sld_exact", "Full SLD matches"], ["subdomains", "Subdomain matches"], ["sld_contains", "Contains SLD"],
    ]) {
        const section = matches[key];
        const group = matchGroup(title, section.count, section.count ? "exact" : "", key === "sld_exact");
        group.append(matchList(section, sld));
        groups.append(group);
    }
    let variationGroups = 0;
    for (const strategy of Object.keys(matches.permutations).sort()) {
        const permutations = matches.permutations[strategy];
        if (!permutations.length) continue;
        variationGroups++;
        const title = strategy.replace(/_/g, " ");
        const group = matchGroup(`${title[0].toUpperCase()}${title.slice(1)} variations`,
            `${permutations.length} permutation${permutations.length === 1 ? "" : "s"}`, "variation");
        for (const section of [...permutations].sort((left, right) => left.permutation < right.permutation ? -1 :
            left.permutation > right.permutation ? 1 : 0)) {
            group.append(element("h4", "permutation-heading",
                `${section.permutation} - ${section.count} match${section.count === 1 ? "" : "es"}`));
            group.append(matchList(section, sld, section.permutation));
        }
        groups.append(group);
    }
    if (!variationGroups) groups.append(element("p", "hint", "No matching variations."));
    resultGroups.replaceChildren(groups);
    resultDomain.textContent = domain;
    resultMeta.textContent = `Source: Domains Monitor | Feed updated: ${new Date(payload.last_updated).toLocaleString()}`;
    resultJson.textContent = JSON.stringify(payload, null, 2);
    result.hidden = false;
}

async function showDomain(domain) {
    const current = ++viewing;
    error.textContent = "";
    status.textContent = `Loading ${domain}...`;
    result.hidden = true;
    try {
        const payload = await request(`/results/${encodeURIComponent(domain)}`);
        if (current !== viewing) return;
        renderResult(domain, payload);
        status.textContent = `Viewing ${domain}.`;
    } catch (failure) {
        if (current === viewing) {
            status.textContent = "";
            error.textContent = failure.message;
        }
    }
}

function downloadLink(domain, resultPath) {
    const download = document.createElement("a");
    download.className = "download";
    download.href = `${resultPath}/${encodeURIComponent(domain)}?download=1`;
    download.download = `${domain}.json`;
    download.title = `Download ${domain}.json`;
    download.setAttribute("aria-label", download.title);
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("class", "icon");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");
    const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
    path.setAttribute("d", "M12 3v12m-5-5 5 5 5-5M5 16v4h14v-4");
    svg.append(path);
    download.append(svg);
    return download;
}

function renderDomains() {
    list.replaceChildren();
    for (const domain of [...domains].sort()) {
        const row = document.createElement("li");
        const link = document.createElement("a");
        link.className = "domain-link";
        link.href = `/results/${encodeURIComponent(domain)}`;
        link.textContent = domain;
        link.addEventListener("click", event => {
            event.preventDefault();
            showDomain(domain);
        });
        row.append(downloadLink(domain, "/results"), link);
        list.append(row);
    }
}

async function refreshDomains() {
    if (busy) return;
    ready = false;
    refresh.disabled = true;
    validate();
    error.textContent = "";
    status.textContent = "Refreshing saved domains...";
    try {
        const [saved, valid] = await Promise.all([request("/temporary"), request("/tlds")]);
        domains = new Set(saved.domains);
        tlds = new Set(valid.tlds);
        ready = true;
        renderDomains();
        if (currentView === "research" && !domains.has(resultDomain.textContent)) {
            const current = ++viewing;
            result.hidden = true;
        }
        status.textContent = domains.size ? `${domains.size} saved domains.` : "No saved domains yet.";
    } catch (failure) {
        status.textContent = "";
        error.textContent = failure.message;
    } finally {
        refresh.disabled = false;
        validate();
    }
}

form.addEventListener("submit", async event => {
    event.preventDefault();
    const domain = validate();
    if (event.submitter !== submit || submit.disabled || !input.reportValidity()) return;
    busy = true;
    viewing++;
    result.hidden = true;
    refresh.disabled = true;
    input.readOnly = true;
    validate();
    error.textContent = "";
    status.textContent = `Searching ${domain}... This can take up to two minutes.`;
    try {
        const payload = await request(`/dns/${encodeURIComponent(domain)}`, {
            method: "POST",
            headers: {"x-amz-content-sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        });
        domains.add(domain);
        renderDomains();
        if (current === viewing && currentView === "research") renderResult(domain, payload);
        status.textContent = `Saved ${domain}.`;
    } catch (failure) {
        status.textContent = "";
        error.textContent = failure.message;
    } finally {
        busy = false;
        refresh.disabled = false;
        input.readOnly = false;
        validate();
    }
});

input.addEventListener("input", validate);
refresh.addEventListener("click", refreshDomains);
refreshDomains();

const researchView = document.getElementById("research-view");
const watchView = document.getElementById("watch-view");
const researchButton = document.getElementById("research-view-button");
const watchButton = document.getElementById("watch-view-button");
const watchForm = document.getElementById("watch-form");
const watchInput = document.getElementById("watch-domain");
const watchSubmit = document.getElementById("watch-submit");
const watchList = document.getElementById("watched-domains");
const watchStatus = document.getElementById("watch-status");
const watchError = document.getElementById("watch-error");
let watchedDomains = new Set();
let watchReady = false;
let watchBusy = false;

function validateWatch() {
    const domain = watchInput.value.trim().toLowerCase().replace(/\.+$/, "");
    const labels = domain.split(".");
    const labelPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
    let message = "";
    if (!domain || labels.length !== 2 || !labels.every(label => labelPattern.test(label))) {
        message = "Enter a domain with two valid ASCII or punycode labels, such as 4n6ir.com.";
    } else if (!tlds.has(labels[1])) {
        message = "The domain must end in a valid TLD.";
    } else if (watchedDomains.has(domain)) {
        message = "You are already watching this domain.";
    }
    watchInput.setCustomValidity(message);
    watchSubmit.disabled = !watchReady || watchBusy || Boolean(message);
    document.getElementById("watch-hint").textContent = domain && message ? message :
        "Enter a domain with a valid TLD to receive daily alerts.";
    return domain;
}

async function showWatch(domain) {
    const current = ++viewing;
    watchError.textContent = "";
    watchStatus.textContent = `Loading ${domain}...`;
    result.hidden = true;
    try {
        const payload = await request(`/watch/results/${encodeURIComponent(domain)}`);
        if (current !== viewing) return;
        renderResult(domain, payload);
        watchStatus.textContent = `Viewing ${domain}.`;
    } catch (failure) {
        if (current === viewing) {
            watchStatus.textContent = "";
            watchError.textContent = failure.message;
        }
    }
}

function renderWatches() {
    watchList.replaceChildren();
    for (const domain of [...watchedDomains].sort()) {
        const row = document.createElement("li");
        const link = element("a", "domain-link", domain);
        link.href = `/watch/results/${encodeURIComponent(domain)}`;
        link.addEventListener("click", event => {
            event.preventDefault();
            showWatch(domain);
        });
        const remove = element("button", "action", "Delete");
        remove.type = "button";
        remove.setAttribute("aria-label", `Delete watch for ${domain}`);
        remove.addEventListener("click", async () => {
            if (watchBusy) return;
            watchBusy = true;
            remove.disabled = true;
            validateWatch();
            watchError.textContent = "";
            try {
                await request(`/watch/delete/${encodeURIComponent(domain)}`, {
                    method: "POST",
                    headers: {"x-amz-content-sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
                });
                watchedDomains.delete(domain);
                if (currentView === "watch" && resultDomain.textContent === domain) {
                    viewing++;
                    result.hidden = true;
                }
                renderWatches();
                watchStatus.textContent = `Removed ${domain}.`;
            } catch (failure) {
                remove.disabled = false;
                watchError.textContent = failure.message;
            } finally {
                watchBusy = false;
                validateWatch();
            }
        });
        row.append(downloadLink(domain, "/watch/results"), link, remove);
        watchList.append(row);
    }
}

async function refreshWatches() {
    watchReady = false;
    validateWatch();
    watchError.textContent = "";
    watchStatus.textContent = "Loading watched domains...";
    try {
        const [saved, valid] = await Promise.all([request("/watch"), request("/tlds")]);
        watchedDomains = new Set(saved.domains);
        tlds = new Set(valid.tlds);
        watchReady = true;
        renderWatches();
        watchStatus.textContent = watchedDomains.size ? `${watchedDomains.size} watched domains.` : "No watched domains yet.";
    } catch (failure) {
        watchStatus.textContent = "";
        watchError.textContent = failure.message;
    } finally {
        validateWatch();
    }
}

function switchView(watching) {
    viewing++;
    currentView = watching ? "watch" : "research";
    result.hidden = true;
    researchView.hidden = watching;
    watchView.hidden = !watching;
    researchButton.setAttribute("aria-pressed", String(!watching));
    watchButton.setAttribute("aria-pressed", String(watching));
    if (watching) refreshWatches();
}

watchForm.addEventListener("submit", async event => {
    event.preventDefault();
    const domain = validateWatch();
    if (event.submitter !== watchSubmit || watchSubmit.disabled || !watchInput.reportValidity()) return;
    watchBusy = true;
    validateWatch();
    watchError.textContent = "";
    try {
        await request(`/watch/add/${encodeURIComponent(domain)}`, {
            method: "POST",
            headers: {"x-amz-content-sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        });
        watchedDomains.add(domain);
        watchInput.value = "";
        renderWatches();
        watchStatus.textContent = `Watching ${domain}.`;
    } catch (failure) {
        watchError.textContent = failure.message;
    } finally {
        watchBusy = false;
        validateWatch();
    }
});
watchInput.addEventListener("input", validateWatch);
researchButton.addEventListener("click", () => switchView(false));
watchButton.addEventListener("click", () => switchView(true));
