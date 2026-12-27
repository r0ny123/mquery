import React, { Component } from "react";

class ErrorBoundary extends Component {
    constructor(props) {
        super(props);

        let error = props.error ? props.error : null;
        this.state = { error: error };
    }

    componentDidUpdate() {
        if (this.props.error !== this.state.error) {
            this.setState({ error: this.props.error });
        }
    }

    componentDidCatch(error) {
        this.setState({ error: error });
    }

    render() {
        if (this.state.error) {
            return (
                <div className="container-fluid">
                    <div className="alert alert-danger">
                        {this.state.error.toString()}
                    </div>
                </div>
            );
        }

        return this.props.children;
    }
}

export default ErrorBoundary;
