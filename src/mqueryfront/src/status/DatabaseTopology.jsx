import React, { Component } from "react";

import ErrorBoundary from "../components/ErrorBoundary";
import api from "../api";

class DatabaseTopology extends Component {
    constructor(props) {
        super(props);

        this.state = {
            datasets: {},
            error: null,
        };
    }

    componentDidMount() {
        api.get("/backend/datasets")
            .then((response) => {
                this.setState({ datasets: response.data.datasets });
            })
            .catch((error) => {
                this.setState({ error: error });
            });
    }

    render() {
        // One row per worker group: its current generation and file count.
        const rows = Object.keys(this.state.datasets).map((id) => (
            <tr key={id}>
                <td>
                    <code>{id}</code>
                </td>
                <td>{this.state.datasets[id]} files</td>
            </tr>
        ));
        const totalCount = Object.values(this.state.datasets).reduce(
            (a, b) => a + b,
            0,
        );

        return (
            <ErrorBoundary error={this.state.error}>
                <h2 className="text-center mq-bottom">Topology</h2>
                <div className="table-responsive">
                    <table className="table table-bordered table-topology">
                        <thead>
                            <tr>
                                <th>Generation</th>
                                <th
                                    data-toggle="tooltip"
                                    title={`Total files: ${totalCount}`}
                                >
                                    # Files
                                </th>
                            </tr>
                        </thead>
                        <tbody>{rows}</tbody>
                    </table>
                </div>
            </ErrorBoundary>
        );
    }
}

export default DatabaseTopology;
