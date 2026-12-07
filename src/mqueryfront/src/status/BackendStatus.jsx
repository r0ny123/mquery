import React, { Component } from "react";

class BackendStatus extends Component {
    render() {
        const rows = this.props.agents.map((agent) => (
            <tr key={agent.name}>
                <td>{agent.name}</td>
                <td>
                    {agent.alive ? (
                        "indexed"
                    ) : (
                        <span className="badge bg-secondary badge-sm">
                            nothing indexed
                        </span>
                    )}
                </td>
            </tr>
        ));

        return (
            <div>
                <h2 className="text-center mq-bottom">Agents</h2>
                <div className="table-responsive">
                    <table className="table table-striped table-bordered">
                        <thead>
                            <tr>
                                <th>Group</th>
                                <th>Index</th>
                            </tr>
                        </thead>
                        <tbody>{rows}</tbody>
                    </table>
                </div>
            </div>
        );
    }
}

export default BackendStatus;
