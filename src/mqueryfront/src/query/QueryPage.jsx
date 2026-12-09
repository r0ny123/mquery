import React, { Component } from "react";
import api, { errorText } from "../api";
import { isStatusFinished } from "../utils";
import QueryLayoutManager from "./QueryLayoutManager";
import ErrorBoundary from "../components/ErrorBoundary";
import { useParams, useLocation, useNavigate } from "react-router";

const INITIAL_STATE = {
    isCollapsed: false,
    rawYara: "",
    queryPlan: null,
    queryError: null,
    matches: [],
    job: null,
    activePage: 1,
    forceSlowQueries: false,
};

const PAGE_SIZE = 20;

class QueryPageInner extends Component {
    constructor(props) {
        super(props);

        this.state = INITIAL_STATE;
        this.editorRef = React.createRef();
        this.trackJobTimeout = null;

        this.handleCollapsePane = this.handleCollapsePane.bind(this);
        this.handleYaraUpdate = this.handleYaraUpdate.bind(this);
        this.handlePageChange = this.handlePageChange.bind(this);
        this.handleSubmitQuery = this.handleSubmitQuery.bind(this);
        this.handleEditQuery = this.handleEditQuery.bind(this);
        this.handleParseQuery = this.handleParseQuery.bind(this);
        this.handleCancelJob = this.handleCancelJob.bind(this);
        this.handleKeepLive = this.handleKeepLive.bind(this);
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
        } else if (this.props.location.key !== prevProps.location.key) {
            const editMode =
                this.props.location.state &&
                this.props.location.state.editQuery;
            // Refresh view into query mode
            this.cancelJobReload();
            this.setState({
                ...INITIAL_STATE,
                rawYara: editMode ? this.state.rawYara : "",
            });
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
        this.props.navigate("/", { editQuery: this.queryHash });
    }

    handleYaraUpdate(value) {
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

    handlePageChange(pageNumber) {
        this.setState({ activePage: pageNumber }, async () => {
            this.setState(await this.loadMatches());
        });
    }

    handleCollapsePane() {
        this.setState((prevState) => ({
            isCollapsed: !prevState.isCollapsed,
        }));
    }

    async fetchJob() {
        // Go to the job mode
        // Load initial job information and start tracking results
        const response = await api.get(`/job/${this.queryHash}`);
        this.setState(
            {
                ...INITIAL_STATE,
                rawYara: response.data.raw_yara,
                isCollapsed: true,
                job: response.data,
            },
            () => {
                this.trackJob();
            },
        );
    }

    async trackJob(checkCertificate = true) {
        // The canary can report after the hunt finishes.
        const { job, matches } = await this.loadMatches();

        this.setState({ job, matches });
        if (!isStatusFinished(job.status, job.retry_at)) {
            this.trackJobTimeout = setTimeout(() => this.trackJob(), 1000);
        } else if (
            Object.values(job.certificate?.canary ?? {}).some(
                (audit) => audit.status === "pending",
            )
        ) {
            this.trackJobTimeout = setTimeout(() => this.trackJob(), 5000);
        } else if (
            checkCertificate &&
            job.status === "done" &&
            !job.certificate
        ) {
            this.trackJobTimeout = setTimeout(() => this.trackJob(false), 5000);
        } else {
            this.trackJobTimeout = null;
        }
    }

    async loadMatches() {
        // Loads matches from the current page
        const OFFSET = (this.state.activePage - 1) * PAGE_SIZE;
        const response = await api.get(`/matches/${this.queryHash}`, {
            offset: OFFSET,
            limit: PAGE_SIZE,
        });
        return response ? response.data : {};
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
        // Cancels perodic job status reload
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
                  totalItemsCount: this.state.job.files_matched,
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
    return (
        <QueryPageInner
            params={useParams()}
            location={useLocation}
            navigate={useNavigate()}
        />
    );
}

export default QueryPage;
