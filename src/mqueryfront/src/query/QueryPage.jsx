import React, { Component } from "react";
import api, { errorText } from "../api";
import { isStatusFinished } from "../utils";
import { latestOnly } from "./latest";
import { loadDraft, saveDraft } from "./draft";
import QueryLayoutManager from "./QueryLayoutManager";
import ErrorBoundary from "../components/ErrorBoundary";
import { useParams, useNavigate } from "react-router";

const CERTIFICATE_WAIT = 5000;

const INITIAL_STATE = {
    isCollapsed: false,
    rawYara: "",
    queryPlan: null,
    queryError: null,
    matches: [],
    job: null,
    activePage: 1,
    forceSlowQueries: false,
    keep: {},
    facets: null,
};

const PAGE_SIZE = 20;

class QueryPageInner extends Component {
    constructor(props) {
        super(props);
        this.latestMatches = latestOnly();
        this.latestFacets = latestOnly();

        // A new search starts from the draft; a job shows its own rule.
        this.state = props.params.hash
            ? INITIAL_STATE
            : { ...INITIAL_STATE, rawYara: loadDraft() };
        this.editorRef = React.createRef();
        this.trackJobTimeout = null;
        this.trackRun = 0;

        this.handleCollapsePane = this.handleCollapsePane.bind(this);
        this.handleYaraUpdate = this.handleYaraUpdate.bind(this);
        this.handlePageChange = this.handlePageChange.bind(this);
        this.handleSubmitQuery = this.handleSubmitQuery.bind(this);
        this.handleEditQuery = this.handleEditQuery.bind(this);
        this.handleParseQuery = this.handleParseQuery.bind(this);
        this.handleCancelJob = this.handleCancelJob.bind(this);
        this.handleKeepLive = this.handleKeepLive.bind(this);
        this.handleFilter = this.handleFilter.bind(this);
        this.handleTag = this.handleTag.bind(this);
    }

    componentDidMount() {
        if (this.queryHash) {
            this.fetchJob();
        }
    }

    componentWillUnmount() {
        this.cancelJobReload();
    }

    componentDidUpdate(prevProps) {
        const prevQueryHash = prevProps.params.hash;
        if (this.queryHash) {
            if (prevQueryHash !== this.queryHash) {
                // Went to the job mode or switched to another job
                this.cancelJobReload();
                this.fetchJob();
            }
        } else if (prevQueryHash) {
            // Left a job for a new search: stop following it and go back
            // to the draft.
            this.cancelJobReload();
            this.trackRun = (this.trackRun ?? 0) + 1;
            this.setState({ ...INITIAL_STATE, rawYara: loadDraft() });
        }
    }

    handleSubmitQuery() {
        this.submitJob("query");
    }

    handleParseQuery() {
        this.submitJob("parse");
    }

    handleEditQuery() {
        // Goes to the query mode keeping the original query
        saveDraft(this.state.rawYara);
        this.props.navigate("/");
    }

    handleYaraUpdate(value) {
        // Only edits come here, never a job's rule as it is shown.
        saveDraft(value);
        this.setState({
            forceSlowQueries: false,
        });
        this.setState({ rawYara: value });
    }

    async handleCancelJob() {
        await api.delete(`/job/${this.queryHash}`);
    }

    async handleKeepLive(live) {
        await api.post(`/job/${this.queryHash}/live`, { live });
        this.cancelJobReload();
        this.trackJob();
    }

    handleFilter(keep) {
        // Only the facets with a value narrow the matches.
        keep = Object.fromEntries(Object.entries(keep).filter(([, v]) => v));
        this.setState({ keep, activePage: 1 }, async () => {
            this.showMatches(await this.loadMatches());
            this.loadFacets();
        });
    }

    showMatches(loaded) {
        // A newer load (another filter or page) overtook this one.
        if (loaded !== undefined) this.setState(loaded);
    }

    async handleTag(name, ids, remove) {
        await api.post(`/tags/${this.queryHash}`, {
            ...this.state.keep,
            name,
            ids,
            remove,
        });
        this.showMatches(await this.loadMatches());
        this.loadFacets();
    }

    handlePageChange(pageNumber) {
        this.setState({ activePage: pageNumber }, async () => {
            this.showMatches(await this.loadMatches());
        });
    }

    handleCollapsePane() {
        this.setState((prevState) => ({
            isCollapsed: !prevState.isCollapsed,
        }));
    }

    fetchJob() {
        // The first page includes the job and its rule.
        this.facetsFinal = false;
        this.pollDelay = null;
        // Until it is here, or if it fails, the submitted rule stays.
        this.setState({ ...INITIAL_STATE, rawYara: this.state.rawYara }, () =>
            this.trackJob(),
        );
    }

    async trackJob(certificateWait = CERTIFICATE_WAIT) {
        // The canary can report after the hunt finishes.
        const run = ++this.trackRun;
        const loaded = await this.loadMatches();
        if (run !== this.trackRun) {
            return; // A newer poll goes on instead.
        }
        if (loaded === undefined) {
            // A filter or page change answered meanwhile: poll again.
            this.trackJobTimeout = setTimeout(
                () => this.trackJob(certificateWait),
                1000,
            );
            return;
        }
        const { job, matches } = loaded;
        const isCollapsed = this.state.job ? this.state.isCollapsed : true;
        this.setState({ job, matches, rawYara: job.raw_yara, isCollapsed });
        // Facets read all the matches: they load once the job is done
        // (and when the filter changes).
        const finished = isStatusFinished(job.status, job.retry_at);
        if (finished && !this.facetsFinal) {
            this.facetsFinal = true;
            this.loadFacets();
        }
        if (!finished) {
            // Most searches end within a moment: look often at first, then
            // back off to once a second.
            const small = job.total_files > 0 && job.total_files <= 1000;
            this.pollDelay ??= small ? 10 : 50;
            this.pollDelay = Math.min(1000, this.pollDelay * 1.5);
            this.trackJobTimeout = setTimeout(
                () => this.trackJob(),
                this.pollDelay,
            );
        } else if (
            Object.values(job.certificate?.canary ?? {}).some(
                (audit) => audit.status === "pending",
            )
        ) {
            this.trackJobTimeout = setTimeout(() => this.trackJob(), 5000);
        } else if (
            certificateWait > 0 &&
            job.status === "done" &&
            !job.certificate
        ) {
            // An early page can beat the certificate. Searches with no
            // candidates have their certificates grouped for 200 ms.
            const early =
                certificateWait === CERTIFICATE_WAIT && job.total_files <= 1000;
            const soon = job.total_files === 0 ? 250 : 25;
            const delay = early ? soon : certificateWait;
            this.trackJobTimeout = setTimeout(
                () => this.trackJob(certificateWait - delay),
                delay,
            );
        } else {
            this.trackJobTimeout = null;
        }
    }

    async loadMatches() {
        // Loads matches from the current page, or undefined if a newer
        // load started meanwhile (its answer is the one to show).
        const OFFSET = (this.state.activePage - 1) * PAGE_SIZE;
        const params = { offset: OFFSET, limit: PAGE_SIZE, ...this.state.keep };
        const response = await this.latestMatches(() =>
            api.get(`/matches/${this.queryHash}`, params),
        );
        return response === undefined ? undefined : (response?.data ?? {});
    }

    async loadFacets() {
        const hash = this.queryHash;
        const response = await this.latestFacets(() =>
            api.get(`/facets/${hash}`, this.state.keep),
        );
        if (response !== undefined && hash === this.queryHash) {
            this.setState({ facets: response.data });
        }
    }

    async submitJob(method) {
        // A parse answer is about the text it was asked for, so it is
        // dropped once that text has changed.
        const editor = this.editorRef.current;
        const model = editor?.getModel();
        const version = model?.getVersionId();
        const current = () =>
            model === editor?.getModel() && version === model?.getVersionId();
        try {
            const response = await api.post("/query", {
                raw_yara: model?.getValue() ?? this.state.rawYara,
                method: method,
                force_slow_queries: this.state.forceSlowQueries,
            });
            if (method === "query") {
                this.props.navigate(`/query/${response.data.query_hash}`);
            } else if (method === "parse" && current()) {
                this.setState({ queryPlan: response.data, queryError: null });
            }
        } catch (error) {
            if (!current()) return;
            const queryError = errorText(error);
            this.setState({ queryError, queryPlan: null });
            // The editor marks the errors where they are, as it does
            // while the rule is written.
            editor?.check();
            if (queryError.includes("You can force a slow query")) {
                this.setState({ forceSlowQueries: true });
            }
        }
    }

    cancelJobReload() {
        // An outstanding page must not restart polling after we leave.
        this.trackRun++;
        if (this.trackJobTimeout !== null) {
            clearTimeout(this.trackJobTimeout);
            this.trackJobTimeout = null;
        }
    }

    get queryHash() {
        return this.props.params.hash;
    }

    render() {
        const pagination = this.state.job
            ? {
                  activePage: this.state.activePage,
                  itemsCountPerPage: PAGE_SIZE,
                  totalItemsCount:
                      this.state.facets?.total ?? this.state.job.files_matched,
                  pageRangeDisplayed: 5,
                  onChange: this.handlePageChange,
              }
            : null;

        return (
            <ErrorBoundary>
                <QueryLayoutManager
                    isCollapsed={this.state.isCollapsed}
                    onCollapsePane={this.handleCollapsePane}
                    qhash={this.queryHash}
                    queryPlan={this.state.queryPlan}
                    queryError={this.state.queryError}
                    job={this.state.job}
                    matches={this.state.matches}
                    pagination={pagination}
                    workbench={{
                        facets: this.state.facets,
                        keep: this.state.keep,
                        onFilter: this.handleFilter,
                        onTag: this.handleTag,
                    }}
                    onCancel={this.handleCancelJob}
                    onKeepLive={this.handleKeepLive}
                    onSubmitQuery={this.handleSubmitQuery}
                    onEditQuery={this.handleEditQuery}
                    onParseQuery={this.handleParseQuery}
                    rawYara={this.state.rawYara}
                    editorRef={this.editorRef}
                    onYaraUpdate={this.handleYaraUpdate}
                    forceSlowQueries={this.state.forceSlowQueries}
                />
            </ErrorBoundary>
        );
    }
}

function QueryPage() {
    return <QueryPageInner params={useParams()} navigate={useNavigate()} />;
}

export default QueryPage;
