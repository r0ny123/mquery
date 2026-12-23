import React, { Component } from "react";
import SearchJobs from "./SearchJobs";
import ErrorBoundary from "../components/ErrorBoundary";
import api from "../api";

const ITEMS_PER_PAGE = 10;
const COLUMNS = [
    { title: "Job name", attributeName: "rule_name" },
    { title: "Author", attributeName: "rule_author" },
    { title: "Status/Progress", attributeName: "status" },
];

class RecentPage extends Component {
    constructor(props) {
        super(props);

        this.state = {
            jobs: [],
            total: 0,
            values: {},
            filter: null,
            activePage: 1,
            error: null,
        };

        this.handleCancelJob = this.handleCancelJob.bind(this);
        this.handleRemove = this.handleRemove.bind(this);
        this.handleFilter = this.handleFilter.bind(this);
        this.handlePageChange = this.handlePageChange.bind(this);
    }

    componentDidMount() {
        this.load(1, null);
    }

    // Only the last page asked for is shown, and what the user does next
    // starts from it, shown or not yet.
    async load(activePage, filter) {
        const request = (this.request = { activePage, filter });
        const params = {
            limit: ITEMS_PER_PAGE,
            offset: (activePage - 1) * ITEMS_PER_PAGE,
        };
        if (filter) params[filter.name] = filter.value;
        try {
            const { data } = await api.get("/job", params);
            if (request !== this.request) return;
            const lastPage = Math.ceil(data.total / ITEMS_PER_PAGE) || 1;
            if (activePage > lastPage) {
                // The last job of the last page was removed.
                this.load(lastPage, filter);
                return;
            }
            this.setState({ ...data, activePage, filter, error: null });
        } catch (error) {
            if (request === this.request) this.setState({ error: error });
        }
    }

    reload() {
        return this.load(this.request.activePage, this.request.filter);
    }

    handlePageChange(pageNumber) {
        this.load(pageNumber, this.request.filter);
    }

    handleCancelJob(id) {
        api.delete(`/job/${id}`).then(() => this.reload());
    }

    handleRemove(id) {
        api.delete(`/query/${id}`).then(() => this.reload());
    }

    handleFilter(name, value, index) {
        const { filter } = this.request;

        // The first value of a column is "All".
        if (index > 0) this.load(1, { name, value });
        else if (filter && filter.name === name) this.load(1, null);
    }

    getHead() {
        const columns = COLUMNS.map((column) => ({
            ...column,
            valueList: [
                "All",
                ...(this.state.values[column.attributeName] || []),
            ],
        }));
        return [
            ...columns,
            { title: "Actions", attributeName: "", valueList: null },
        ];
    }

    render() {
        const { jobs, total, filter, activePage } = this.state;

        const pagination = {
            activePage: activePage,
            itemsCountPerPage: ITEMS_PER_PAGE,
            totalItemsCount: total,
            pageRangeDisplayed: 5,
            onChange: this.handlePageChange,
        };

        return (
            <ErrorBoundary error={this.state.error}>
                <SearchJobs
                    jobs={jobs}
                    filter={filter}
                    head={this.getHead()}
                    onFilter={this.handleFilter}
                    onRemove={this.handleRemove}
                    onCancel={this.handleCancelJob}
                    pagination={pagination}
                />
            </ErrorBoundary>
        );
    }
}

export default RecentPage;
