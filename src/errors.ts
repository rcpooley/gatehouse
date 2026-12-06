/** A refusal with an HTTP status and a stable code. `message` is written for the person. */
export class GatehouseError extends Error {
	status: number;
	code: string;
	constructor(status: number, code: string, message: string) {
		super(message);
		this.name = "GatehouseError";
		this.status = status;
		this.code = code;
	}
}
