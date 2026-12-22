(() => {
    const state = {
        scope: "My Social Media Include",
        keywords: "MST, MST Blockchain, MST Token",
        selectedPlatforms: null, // null means initialize from active_in_scope
        pipelineFinished: false,
        charts: {
            pie: null,
            bar: null,
            trend: null,
        },
    };

    const SENTIMENT_COLORS = {
        positive: "#247A53",
        negative: "#C44949",
        neutral: "#8C8980",
        mixed: "#B9975B",
    };

    const els = {
        sidebar: document.getElementById("sidebar"),
        sidebarToggleBtn: document.getElementById("sidebarToggleBtn"),
        sidebarCloseBtn: document.getElementById("sidebarCloseBtn"),
        sidebarBackdrop: document.getElementById("sidebarBackdrop"),
        scopeRadios: document.querySelectorAll('input[name="scopeFilter"]'),
        scopeStatusBanner: document.getElementById("scopeStatusBanner"),
        excludeSection: document.getElementById("excludeSection"),
        showExclusionDebug: document.getElementById("showExclusionDebug"),
        exclusionDebugWrap: document.getElementById("exclusionDebugWrap"),
        exclusionDebugBody: document.getElementById("exclusionDebugBody"),
        keywordsInput: document.getElementById("keywordsInput"),
        maxPostsSlider: document.getElementById("maxPostsSlider"),
        maxPostsValue: document.getElementById("maxPostsValue"),
        sidebarRunPipelineBtn: document.getElementById("sidebarRunPipelineBtn"),
        sidebarRunApifyBtn: document.getElementById("sidebarRunApifyBtn"),
        mainRunPipelineBtn: document.getElementById("mainRunPipelineBtn"),
        mainRunApifyBtn: document.getElementById("mainRunApifyBtn"),
        pipelineAlertBanner: document.getElementById("pipelineAlertBanner"),
        pipelineSuccessBanner: document.getElementById("pipelineSuccessBanner"),
        loadingSpinner: document.getElementById("loadingSpinner"),
        loadingSpinnerText: document.getElementById("loadingSpinnerText"),
        pageCaption: document.getElementById("pageCaption"),
        kpiTotalValue: document.getElementById("kpiTotalValue"),
        kpiPosValue: document.getElementById("kpiPosValue"),
        kpiNegValue: document.getElementById("kpiNegValue"),
        kpiNeuValue: document.getElementById("kpiNeuValue"),
        latestTsPill: document.getElementById("latestTsPill"),
        channelsList: document.getElementById("channelsList"),
        pieCanvas: document.getElementById("sentimentPieChart"),
        barCanvas: document.getElementById("platformBarChart"),
        trendCanvas: document.getElementById("monthlyTrendChart"),
        pieEmptyMsg: document.getElementById("pieEmptyMsg"),
        barEmptyMsg: document.getElementById("barEmptyMsg"),
        trendEmptyMsg: document.getElementById("trendEmptyMsg"),
        hashtagsTableWrap: document.getElementById("hashtagsTableWrap"),
        hashtagsBody: document.getElementById("hashtagsBody"),
        hashtagsEmptyMsg: document.getElementById("hashtagsEmptyMsg"),
        recentTableTitle: document.getElementById("recentTableTitle"),
        platformChips: document.getElementById("platformChips"),
        recentTableWrap: document.getElementById("recentTableWrap"),
        recentPostsBody: document.getElementById("recentPostsBody"),
        recentEmptyMsg: document.getElementById("recentEmptyMsg"),
    };

    function escapeHtml(text) {
        const div = document.createElement("div");
        div.textContent = text == null ? "" : String(text);
        return div.innerHTML;
    }

    function setLoading(isLoading, label = "Refreshing data...") {
        els.loadingSpinnerText.textContent = label;
        els.loadingSpinner.classList.toggle("hidden", !isLoading);
    }

    function setButtonsDisabled(disabled) {
        [
            els.sidebarRunPipelineBtn,
            els.sidebarRunApifyBtn,
            els.mainRunPipelineBtn,
            els.mainRunApifyBtn,
        ].forEach((btn) => {
            btn.disabled = disabled;
        });
    }

    async function fetchDashboard() {
        setLoading(true, "Loading dashboard...");
        try {
            const params = new URLSearchParams({
                scope: state.scope,
                keywords: state.keywords,
            });
            if (Array.isArray(state.selectedPlatforms) && state.selectedPlatforms.length > 0) {
                params.set("platforms", state.selectedPlatforms.join(","));
            }
            const res = await fetch(`/sentiment/api/dashboard?${params.toString()}`);
            if (!res.ok) {
                throw new Error(`HTTP ${res.status}`);
            }
            const data = await res.json();
            renderDashboard(data);
        } catch (err) {
            console.error("Failed to fetch dashboard data:", err);
        } finally {
            setLoading(false);
        }
    }

    function renderDashboard(data) {
        const total = data.metrics.total_count;
        const scopeTotal = data.metrics.scope_total;

        // Caption & Sidebar Status
        els.pageCaption.innerHTML = `Filter active: <strong>${escapeHtml(data.scope)}</strong> (${total.toLocaleString()} items analyzed out of ${scopeTotal.toLocaleString()} total in scope)`;
        els.scopeStatusBanner.textContent = data.scope_message;

        // Exclusion debug & official pages section
        const isExclude = data.scope === "My Social Media Exclude";
        els.excludeSection.classList.toggle("hidden", !isExclude);
        if (isExclude && Array.isArray(data.exclusion_debug)) {
            els.exclusionDebugBody.innerHTML = data.exclusion_debug
                .map(
                    (row) =>
                        `<tr><td>${escapeHtml(row.platform)}</td><td>${row.before}</td><td>${row.after}</td><td>${row.official_excluded}</td></tr>`
                )
                .join("");
        }

        // Max Posts Slider (mirrors Streamlit behavior)
        const minPosts = scopeTotal > 0 ? 1 : 0;
        const maxPosts = Math.max(1, scopeTotal);
        els.maxPostsSlider.min = String(minPosts);
        els.maxPostsSlider.max = String(maxPosts);
        els.maxPostsSlider.value = String(maxPosts);
        els.maxPostsValue.textContent = String(scopeTotal);

        // KPI Cards
        els.kpiTotalValue.textContent = total.toLocaleString();
        els.kpiPosValue.textContent = `${data.metrics.positive_pct.toFixed(1)}%`;
        els.kpiNegValue.textContent = `${data.metrics.negative_pct.toFixed(1)}%`;
        els.kpiNeuValue.textContent = `${data.metrics.neutral_pct.toFixed(1)}% NEU`;

        // Row 2 Panels
        els.latestTsPill.textContent = `🕒 ${data.latest_timestamp}`;

        els.channelsList.innerHTML = data.channels
            .map((ch) => {
                const statusTxt = ch.count > 0 ? "Live" : "Standby";
                return `
                    <div class="channel-row">
                        <div class="channel-left">
                            <span class="channel-badge" style="background:${escapeHtml(ch.color)};">${escapeHtml(ch.icon)}</span>
                            <div>
                                <div class="channel-name">${escapeHtml(ch.name)}</div>
                                <div class="channel-meta">${ch.count.toLocaleString()} synced records</div>
                            </div>
                        </div>
                        <span class="exec-pill ${escapeHtml(ch.badge)}">${statusTxt}</span>
                    </div>
                `;
            })
            .join("");

        // Charts
        renderPieChart(data.charts.pie, total > 0);
        renderPlatformBarChart(data.charts.platform_bar, total > 0);
        renderMonthlyTrendChart(data.charts.monthly_trend, total > 0);

        // Tables
        renderHashtagsTable(data.top_hashtags);
        renderPlatformChips(data.table.platform_options, data.table.active_in_scope);
        els.recentTableTitle.textContent = data.table.title;
        renderRecentPostsTable(data.table.posts);
    }

    function renderPieChart(pieData, hasData) {
        if (state.charts.pie) {
            state.charts.pie.destroy();
            state.charts.pie = null;
        }
        els.pieCanvas.classList.toggle("hidden", !hasData);
        els.pieEmptyMsg.classList.toggle("hidden", hasData);
        if (!hasData || typeof Chart === "undefined") return;

        const labels = ["positive", "negative", "neutral"];
        const values = labels.map((k) => pieData[k] || 0);

        const isMobile = window.innerWidth < 640;

        state.charts.pie = new Chart(els.pieCanvas, {
            type: "pie",
            data: {
                labels,
                datasets: [
                    {
                        data: values,
                        backgroundColor: labels.map((k) => SENTIMENT_COLORS[k]),
                        borderColor: "#FFFFFF",
                        borderWidth: 2,
                    },
                ],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: isMobile ? "bottom" : "right",
                        labels: { color: "#18221D", font: { family: "Plus Jakarta Sans", weight: "600" } },
                    },
                },
            },
        });
    }

    function renderPlatformBarChart(barData, hasData) {
        if (state.charts.bar) {
            state.charts.bar.destroy();
            state.charts.bar = null;
        }
        els.barCanvas.classList.toggle("hidden", !hasData);
        els.barEmptyMsg.classList.toggle("hidden", hasData);
        if (!hasData || typeof Chart === "undefined") return;

        const order = ["negative", "neutral", "positive"];
        const datasets = order.map((s) => ({
            label: s,
            data: barData.series[s] || [],
            backgroundColor: SENTIMENT_COLORS[s],
            borderRadius: 4,
        }));

        state.charts.bar = new Chart(els.barCanvas, {
            type: "bar",
            data: {
                labels: barData.platforms,
                datasets,
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: "top",
                        labels: { color: "#18221D", font: { family: "Plus Jakarta Sans", weight: "600" } },
                    },
                },
                scales: {
                    x: {
                        grid: { display: false },
                        ticks: { color: "#18221D" },
                    },
                    y: {
                        beginAtZero: true,
                        grid: { color: "#EDE8DD" },
                        ticks: { color: "#5F635E", precision: 0 },
                    },
                },
            },
        });
    }

    function renderMonthlyTrendChart(trendData, hasData) {
        if (state.charts.trend) {
            state.charts.trend.destroy();
            state.charts.trend = null;
        }
        const seriesKeys = Object.keys(trendData.series || {});
        const valid = hasData && seriesKeys.length > 0;
        els.trendCanvas.classList.toggle("hidden", !valid);
        els.trendEmptyMsg.classList.toggle("hidden", valid);
        if (!valid || typeof Chart === "undefined") return;

        const datasets = seriesKeys.map((s) => ({
            label: s,
            data: trendData.series[s],
            borderColor: SENTIMENT_COLORS[s] || "#247A53",
            backgroundColor: SENTIMENT_COLORS[s] || "#247A53",
            tension: 0.2,
            pointRadius: 4,
            fill: false,
        }));

        state.charts.trend = new Chart(els.trendCanvas, {
            type: "line",
            data: {
                labels: trendData.months,
                datasets,
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: "top",
                        align: "end",
                        labels: { color: "#18221D", font: { family: "Plus Jakarta Sans", weight: "600" } },
                    },
                },
                scales: {
                    x: {
                        grid: { color: "#EDE8DD" },
                        ticks: { color: "#18221D" },
                    },
                    y: {
                        beginAtZero: true,
                        grid: { color: "#EDE8DD" },
                        ticks: { color: "#5F635E", precision: 0 },
                    },
                },
            },
        });
    }

    function renderHashtagsTable(hashtags) {
        const hasTags = Array.isArray(hashtags) && hashtags.length > 0;
        els.hashtagsTableWrap.classList.toggle("hidden", !hasTags);
        els.hashtagsEmptyMsg.classList.toggle("hidden", hasTags);
        if (!hasTags) {
            els.hashtagsBody.innerHTML = "";
            return;
        }
        els.hashtagsBody.innerHTML = hashtags
            .map(
                (t) =>
                    `<tr><td>${escapeHtml(t.hashtag)}</td><td class="num-col"><strong>${t.count}</strong></td></tr>`
            )
            .join("");
    }

    function renderPlatformChips(options, activeInScope) {
        if (state.selectedPlatforms === null) {
            state.selectedPlatforms = [...activeInScope];
        }
        els.platformChips.innerHTML = options
            .map((plat) => {
                const isSelected = state.selectedPlatforms.includes(plat);
                return `<button type="button" class="platform-chip ${isSelected ? "selected" : ""}" data-platform="${escapeHtml(plat)}">${escapeHtml(plat)}</button>`;
            })
            .join("");

        els.platformChips.querySelectorAll(".platform-chip").forEach((chip) => {
            chip.addEventListener("click", () => {
                const p = chip.getAttribute("data-platform");
                if (state.selectedPlatforms.includes(p)) {
                    state.selectedPlatforms = state.selectedPlatforms.filter((item) => item !== p);
                } else {
                    state.selectedPlatforms = [...state.selectedPlatforms, p];
                }
                fetchDashboard();
            });
        });
    }

    function renderRecentPostsTable(posts) {
        const hasPosts = Array.isArray(posts) && posts.length > 0;
        els.recentTableWrap.classList.toggle("hidden", !hasPosts);
        els.recentEmptyMsg.classList.toggle("hidden", hasPosts);
        if (!hasPosts) {
            els.recentPostsBody.innerHTML = "";
            return;
        }
        els.recentPostsBody.innerHTML = posts
            .map((row) => {
                const link = row.profile_link || "";
                const isUrl = /^https?:\/\//i.test(link);
                const linkCell = isUrl
                    ? `<a class="profile-link" href="${escapeHtml(link)}" target="_blank" rel="noopener">${escapeHtml(link)}</a>`
                    : escapeHtml(link);
                const sent = (row.sentiment || "neutral").toLowerCase();
                return `
                    <tr>
                        <td style="white-space:nowrap;">${escapeHtml(row.created_at)}</td>
                        <td>${escapeHtml(row.author)}</td>
                        <td>${linkCell}</td>
                        <td>${escapeHtml(row.platform)}</td>
                        <td><span class="sentiment-pill ${escapeHtml(sent)}">${escapeHtml(sent)}</span></td>
                        <td class="comment-cell">${escapeHtml(row.comment)}</td>
                    </tr>
                `;
            })
            .join("");
    }

    async function runPipeline(requireToken) {
        els.pipelineAlertBanner.classList.add("hidden");
        setButtonsDisabled(true);
        setLoading(
            true,
            requireToken
                ? "Fetching real data via Apify and analyzing sentiments..."
                : "Fetching data and running sentiment analysis..."
        );
        try {
            const maxItems = Number(els.maxPostsSlider ? els.maxPostsSlider.value : 50) || 20;
            const res = await fetch("/sentiment/api/run-pipeline", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    keywords: state.keywords,
                    max_items: maxItems,
                    require_token: requireToken,
                }),
            });
            const body = await res.json();
            if (!res.ok) {
                throw new Error(body.detail || "Pipeline execution failed.");
            }
            const processed = body && body.result ? (body.result.processed || 0) : 0;
            state.pipelineFinished = true;
            if (els.pipelineSuccessBanner) {
                els.pipelineSuccessBanner.textContent = processed > 0
                    ? `Pipeline finished! Processed ${processed} new post(s)/comment(s).`
                    : "Pipeline finished, but no new posts were returned for those keywords.";
                els.pipelineSuccessBanner.classList.remove("hidden");
            }
            await fetchDashboard();
        } catch (err) {
            els.pipelineAlertBanner.textContent = err.message;
            els.pipelineAlertBanner.classList.remove("hidden");
        } finally {
            setButtonsDisabled(false);
            setLoading(false);
        }
    }

    // Event Wiring
    function setSidebarOpen(open) {
        els.sidebar.classList.toggle("open", open);
        els.sidebarBackdrop.classList.toggle("hidden", !open);
        document.body.style.overflow = open ? "hidden" : "";
    }

    els.sidebarToggleBtn.addEventListener("click", () => {
        setSidebarOpen(!els.sidebar.classList.contains("open"));
    });
    if (els.sidebarCloseBtn) {
        els.sidebarCloseBtn.addEventListener("click", () => setSidebarOpen(false));
    }
    if (els.sidebarBackdrop) {
        els.sidebarBackdrop.addEventListener("click", () => setSidebarOpen(false));
    }
    document.addEventListener("keydown", (e) => {
        if (e.key === "Escape" && els.sidebar.classList.contains("open")) {
            setSidebarOpen(false);
        }
    });

    els.scopeRadios.forEach((radio) => {
        radio.addEventListener("change", (e) => {
            if (e.target.checked) {
                state.scope = e.target.value;
                state.selectedPlatforms = null; // reset platform selection on scope switch
                fetchDashboard();
            }
        });
    });

    els.showExclusionDebug.addEventListener("change", (e) => {
        els.exclusionDebugWrap.classList.toggle("hidden", !e.target.checked);
    });

    let kwDebounce = null;
    els.keywordsInput.addEventListener("input", (e) => {
        state.keywords = e.target.value;
        clearTimeout(kwDebounce);
        kwDebounce = setTimeout(fetchDashboard, 250);
    });

    els.sidebarRunPipelineBtn.addEventListener("click", () => runPipeline(false));
    els.mainRunPipelineBtn.addEventListener("click", () => runPipeline(false));
    els.sidebarRunApifyBtn.addEventListener("click", () => runPipeline(true));
    els.mainRunApifyBtn.addEventListener("click", () => runPipeline(true));

    // Initial load
    fetchDashboard();
})();
