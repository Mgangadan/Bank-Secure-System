document.addEventListener("DOMContentLoaded", () => {
  const sidebar = document.getElementById("dashboard-sidebar");
  const sidebarToggle = document.getElementById("sidebar-toggle");
  const search = document.getElementById("transaction-search");
  const globalSearch = document.getElementById("dashboard-search");
  const statusFilter = document.getElementById("transaction-status-filter");
  const rows = Array.from(document.querySelectorAll("[data-transaction-row]"));
  const noResults = document.getElementById("no-search-results");
  const chartWrap = document.getElementById("activity-chart-wrap");
  const chartCanvas = document.getElementById("activity-chart");
  const chartEmpty = document.getElementById("activity-empty");
  const chartError = document.getElementById("activity-error");
  let activityChart;

  if (sidebar && sidebarToggle) {
    sidebarToggle.addEventListener("click", () => {
      const isOpen = sidebar.classList.toggle("is-open");
      sidebarToggle.setAttribute("aria-expanded", String(isOpen));
      sidebarToggle.setAttribute("aria-label", isOpen ? "Close navigation" : "Open navigation");
    });

    document.addEventListener("click", (event) => {
      if (
        window.innerWidth <= 720 &&
        sidebar.classList.contains("is-open") &&
        !sidebar.contains(event.target) &&
        !sidebarToggle.contains(event.target)
      ) {
        sidebar.classList.remove("is-open");
        sidebarToggle.setAttribute("aria-expanded", "false");
        sidebarToggle.setAttribute("aria-label", "Open navigation");
      }
    });
  }

  const filterTransactions = () => {
    const query = (search ? search.value : "").trim().toLowerCase();
    const status = statusFilter ? statusFilter.value : "";
    let visibleRows = 0;

    rows.forEach((row) => {
      const matchesQuery = row.dataset.search.includes(query);
      const matchesStatus = !status || row.dataset.status === status;
      const visible = matchesQuery && matchesStatus;
      row.hidden = !visible;
      if (visible) visibleRows += 1;
    });

    if (noResults) noResults.hidden = visibleRows > 0 || rows.length === 0;
  };

  if (search) search.addEventListener("input", filterTransactions);
  if (statusFilter) statusFilter.addEventListener("change", filterTransactions);
  if (globalSearch && search) {
    globalSearch.addEventListener("input", () => {
      search.value = globalSearch.value;
      filterTransactions();
    });
  }

  document.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
      event.preventDefault();
      globalSearch?.focus();
    }
    if (event.key === "Enter" && event.target === globalSearch) {
      document.querySelector(".transactions-panel")?.scrollIntoView({ behavior: "smooth", block: "start" });
    }
    if (event.key === "Escape" && sidebar && sidebar.classList.contains("is-open")) {
      sidebar.classList.remove("is-open");
      sidebarToggle?.setAttribute("aria-expanded", "false");
    }
  });

  const periodButtons = Array.from(document.querySelectorAll("[data-period]"));
  const setChartMessage = (messageElement) => {
    if (chartCanvas) chartCanvas.hidden = Boolean(messageElement);
    if (chartEmpty) chartEmpty.hidden = messageElement !== chartEmpty;
    if (chartError) chartError.hidden = messageElement !== chartError;
  };

  const loadActivity = async (period) => {
    if (!chartWrap || !chartCanvas) return;
    if (!window.Chart) {
      setChartMessage(chartError);
      return;
    }

    try {
      const response = await fetch(
        `${chartWrap.dataset.activityUrl}?period=${encodeURIComponent(period)}`,
        { headers: { Accept: "application/json" } }
      );
      if (!response.ok) throw new Error("Unable to load transaction activity");
      const data = await response.json();
      const datasets = [
        { label: "Deposits", values: data.deposits, color: "#3d8b72" },
        { label: "Withdrawals", values: data.withdrawals, color: "#c4a35a" },
        { label: "Transfers", values: data.transfers, color: "#598db6" },
      ];
      const hasActivity = datasets.some((dataset) => dataset.values.some((value) => value > 0));
      if (!hasActivity) {
        if (activityChart) activityChart.destroy();
        setChartMessage(chartEmpty);
        return;
      }

      setChartMessage(null);
      const chartData = {
        labels: data.labels,
        datasets: datasets.map((dataset) => ({
          label: dataset.label,
          data: dataset.values,
          borderColor: dataset.color,
          backgroundColor: `${dataset.color}22`,
          borderWidth: 2,
          pointRadius: period === "weekly" ? 2 : 0,
          pointHoverRadius: 4,
          tension: 0.35,
          fill: false,
        })),
      };

      if (activityChart) {
        activityChart.data = chartData;
        activityChart.update();
      } else {
        activityChart = new Chart(chartCanvas.getContext("2d"), {
          type: "line",
          data: chartData,
          options: {
            responsive: true,
            maintainAspectRatio: false,
            interaction: { intersect: false, mode: "index" },
            plugins: {
              legend: { display: false },
              tooltip: {
                backgroundColor: "#10243b",
                padding: 10,
                callbacks: {
                  label: (context) => `${context.dataset.label}: KSh ${Number(context.parsed.y).toLocaleString("en-KE", { minimumFractionDigits: 2 })}`,
                },
              },
            },
            scales: {
              x: {
                grid: { display: false },
                ticks: { color: "#8996a3", maxTicksLimit: period === "weekly" ? 7 : 8, font: { size: 9 } },
                border: { display: false },
              },
              y: {
                beginAtZero: true,
                grid: { color: "#edf1f4", drawTicks: false },
                ticks: {
                  color: "#8996a3",
                  padding: 9,
                  font: { size: 9 },
                  callback: (value) => `KSh ${Number(value).toLocaleString("en-KE")}`,
                },
                border: { display: false },
              },
            },
          },
        });
      }
    } catch (error) {
      if (activityChart) activityChart.destroy();
      activityChart = null;
      setChartMessage(chartError);
    }
  };

  periodButtons.forEach((button) => {
    button.addEventListener("click", () => {
      periodButtons.forEach((periodButton) => {
        const active = periodButton === button;
        periodButton.classList.toggle("is-active", active);
        periodButton.setAttribute("aria-pressed", String(active));
      });
      loadActivity(button.dataset.period);
    });
  });

  loadActivity("weekly");
});
