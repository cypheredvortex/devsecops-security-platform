export function el(tag, classes = "", text = "") {
  const element = document.createElement(tag);
  if (classes) element.className = classes;
  element.textContent = text;
  return element;
}

export const formatNumber = value => new Intl.NumberFormat().format(value);
const dateFormat = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium", timeStyle: "short", timeZone: "UTC",
});
const eventDateFormat = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium", timeStyle: "medium", timeZone: "UTC",
});
export function time(value, showSeconds = false) {
  if (!value || !Number.isFinite(Date.parse(value))) return "Time unavailable";
  return (showSeconds ? eventDateFormat : dateFormat).format(new Date(value)) + " UTC";
}

const tones = {
  PASS: "pass", SUCCEEDED: "pass", Healthy: "pass", FAIL: "fail", FAILED: "fail",
  BLOCK: "fail", BLOCKED: "fail", ERROR: "fail", Unreachable: "fail", Unexpected: "warn",
  WARN: "warn", Degraded: "warn", Emergency: "fail", Alert: "fail", Critical: "fail",
  Error: "fail", Warning: "warn", EXCEPTED: "info", INFO: "info", Notice: "info",
};
export const tone = value => tones[value] || "info";

export function badge(value) {
  return el("span", "badge " + tone(value), value);
}

export function empty(message) {
  return el("p", "empty", message);
}

export function link(label, page) {
  const anchor = el("a", "inline-link", label);
  anchor.href = "#" + page;
  return anchor;
}

export function missing(record) {
  return record?.status === "invalid" ? "The report could not be read or is incomplete." : "This dataset has no report for this section.";
}

export function source(record) {
  if (!record) return "";
  return record.source + (record.modified ? " · file modified " + time(record.modified) : "");
}

export function panel(title, description = "", action = null) {
  const section = el("section", "panel");
  const header = el("header", "panel-head");
  const heading = el("div");
  heading.append(el("h2", "", title));
  if (description) heading.append(el("p", "", description));
  header.append(heading);
  if (action) header.append(action);
  const body = el("div", "panel-body");
  section.append(header, body);
  return {section, body};
}

export function foot(section, text) {
  if (text) section.append(el("p", "panel-foot mono", text));
}

export function metric(label, value, detail, {color = "", page, icon = "↗"} = {}) {
  const card = el(page ? "a" : "div", "metric");
  if (page) card.href = "#" + page;
  const caption = el("div", "metric-label", label);
  const symbol = el("span", "", icon);
  symbol.setAttribute("aria-hidden", "true");
  caption.append(symbol);
  card.append(caption, el("div", "metric-value " + color, value), el("div", "metric-detail", detail));
  return card;
}

export function bar(label, value, max, color, baseline = false) {
  const progress = el("progress", "bar " + color + (baseline ? " baseline" : ""));
  progress.max = max;
  progress.value = value;
  progress.title = label + " · " + formatNumber(value);
  progress.setAttribute("aria-label", progress.title);
  return progress;
}

const PAGE_SIZE = 10;

/** A table with local search, optional status/date filters, stable sorting and pagination. */
export function table({title, description, rows, columns, filter, dates = false, state, inspect}) {
  const {section, body} = panel(title, description);
  body.remove();
  const controls = el("div", "toolbar-filters");
  const search = el("input");
  search.type = "search";
  search.placeholder = "Search records";
  search.value = state.query || "";
  const searchLabel = el("label", "search", "Search " + title.toLowerCase());
  searchLabel.append(search);
  controls.append(searchLabel);
  let select;
  if (filter) {
    const label = el("label", "", filter.label);
    select = el("select");
    select.setAttribute("aria-label", filter.label);
    const options = [["", filter.all || "All " + filter.label.toLowerCase() + "s"],
      ...filter.options.map(value => [value, value])];
    for (const [value, name] of options) {
      const option = el("option", "", name);
      option.value = value;
      select.append(option);
    }
    select.value = state.filter || "";
    label.append(select);
    controls.append(label);
  }
  if (dates) {
    for (const [key, labelText] of [["from", "From (UTC)"], ["until", "Through (UTC)"]]) {
      const label = el("label", "", labelText);
      const field = el("input");
      field.type = "date";
      field.value = state[key] || "";
      field.addEventListener("change", () => change(key, field.value));
      label.append(field);
      controls.append(label);
    }
  }
  const reset = el("button", "secondary", "Clear filters");
  reset.type = "button";
  controls.append(reset);
  const scroll = el("div", "table-scroll");
  scroll.tabIndex = 0;
  scroll.setAttribute("role", "region");
  scroll.setAttribute("aria-label", title + " table");
  const grid = el("table");
  const head = el("thead");
  const headers = el("tr");
  const tbody = el("tbody");
  const sortHeaders = columns.map(column => {
    const th = el("th");
    th.scope = "col";
    const button = el("button", "", column.label);
    button.type = "button";
    button.addEventListener("click", () => {
      state.direction = state.sort === column.key ? -(state.direction || 1) : 1;
      state.sort = column.key;
      state.page = 0;
      draw();
    });
    th.append(button);
    headers.append(th);
    return {th, button};
  });
  if (inspect) {
    const detailHeading = el("th", "", "Details");
    detailHeading.scope = "col";
    headers.append(detailHeading);
  }
  head.append(headers);
  grid.append(head, tbody);
  scroll.append(grid);
  const footer = el("div", "table-footer");
  const count = el("span");
  count.setAttribute("role", "status");
  const pager = el("div", "pager");
  const prev = el("button", "secondary", "Previous");
  const next = el("button", "secondary", "Next");
  prev.type = next.type = "button";
  pager.append(prev, next);
  footer.append(count, pager);
  section.append(controls, scroll, footer);

  function change(key, value) {
    state[key] = value;
    state.page = 0;
    draw();
  }

  function draw() {
    const query = (state.query || "").trim().toLowerCase();
    const badRange = dates && state.from && state.until && state.from > state.until;
    const hits = badRange ? [] : rows.filter(row =>
      (!query || columns.some(({key}) => String(row[key]).toLowerCase().includes(query))) &&
      (!state.filter || row[filter?.key] === state.filter) &&
      (!state.from || row.time.slice(0, 10) >= state.from) &&
      (!state.until || row.time.slice(0, 10) <= state.until));
    if (state.sort) {
      const {order} = columns.find(column => column.key === state.sort);
      const collator = new Intl.Collator(undefined, {numeric: state.sort !== "time"});
      hits.sort((a, b) => {
        const first = a[state.sort];
        const second = b[state.sort];
        const ranked = order ? order.indexOf(first) - order.indexOf(second) : 0;
        return (ranked || collator.compare(String(first), String(second))) * state.direction;
      });
    }
    columns.forEach(({key, label}, index) => {
      const {th, button} = sortHeaders[index];
      th.removeAttribute("aria-sort");
      button.textContent = label;
      if (state.sort === key) {
        th.setAttribute("aria-sort", state.direction === 1 ? "ascending" : "descending");
        button.textContent += state.direction === 1 ? " ↑" : " ↓";
      }
    });
    state.page = Math.min(state.page || 0, Math.max(0, Math.ceil(hits.length / PAGE_SIZE) - 1));
    const start = state.page * PAGE_SIZE;
    tbody.replaceChildren();
    for (const row of hits.slice(start, start + PAGE_SIZE)) {
      const tr = el("tr");
      for (const column of columns) {
        const cell = el("td");
        const value = row[column.key];
        if (column.format) cell.append(column.format(value));
        else cell.textContent = value;
        tr.append(cell);
      }
      if (inspect) {
        const td = el("td");
        const button = el("button", "record", "Inspect");
        button.type = "button";
        button.setAttribute("aria-label", "Inspect " + (row.rule || row.check || row.id));
        button.addEventListener("click", () => inspect(row));
        td.append(button);
        tr.append(td);
      }
      tbody.append(tr);
    }
    if (!hits.length) {
      const tr = el("tr");
      const cell = el("td", "muted", badRange ? "The end date must be on or after the start date." :
        rows.length ? "No records match these filters." : "The report has no records.");
      cell.colSpan = columns.length + Number(Boolean(inspect));
      tr.append(cell);
      tbody.append(tr);
    }
    count.textContent = hits.length ? `${start + 1}–${Math.min(start + PAGE_SIZE, hits.length)} of ${formatNumber(hits.length)} records` : "0 records";
    prev.disabled = start === 0;
    next.disabled = start + PAGE_SIZE >= hits.length;
    reset.disabled = ![state.query, state.filter, state.from, state.until].some(Boolean);
  }

  search.addEventListener("input", () => change("query", search.value));
  select?.addEventListener("change", () => change("filter", select.value));
  prev.addEventListener("click", () => changePage(-1));
  next.addEventListener("click", () => changePage(1));
  function changePage(offset) {
    state.page += offset;
    draw();
  }
  reset.addEventListener("click", () => {
    Object.assign(state, {query: "", filter: "", from: "", until: "", page: 0});
    controls.querySelectorAll("input, select").forEach(field => { field.value = ""; });
    search.focus();
    draw();
    section.dispatchEvent(new Event("filterchange"));
  });
  select?.addEventListener("change", () => section.dispatchEvent(new Event("filterchange")));
  draw();
  return {
    section,
    setFilter(value) {
      if (select) select.value = value;
      change("filter", value);
      section.dispatchEvent(new Event("filterchange"));
    },
  };
}
