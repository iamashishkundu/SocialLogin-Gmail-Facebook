// File: social-login-post-confirmation/index.mjs (Runtime: nodejs24.x, arm64)
import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { DynamoDBDocumentClient, PutCommand } from "@aws-sdk/lib-dynamodb";

const TABLE_NAME = process.env.TABLE_NAME?.trim();
if (!TABLE_NAME) {
    throw new Error("Missing required environment variable: TABLE_NAME");
}

const ddbClient = new DynamoDBClient({});
const docClient = DynamoDBDocumentClient.from(ddbClient, {
    marshallOptions: {
        removeUndefinedValues: true,
    },
});

const deriveProvider = (userName) => {
    if (typeof userName !== "string") {
        return "Cognito";
    }
    if (userName.startsWith("Google_")) {
        return "Google";
    }
    if (userName.startsWith("Facebook_")) {
        return "Facebook";
    }
    return "Cognito";
};

export const handler = async (event) => {
    if (event?.triggerSource !== "PostConfirmation_ConfirmSignUp") {
        return event;
    }

    const attributes = event?.request?.userAttributes ?? {};
    const userId = attributes.sub;

    if (typeof userId !== "string" || userId.length === 0) {
        console.error("PostConfirmation skipped: missing user sub attribute");
        return event;
    }

    const now = new Date().toISOString();
    const item = {
        userId,
        provider: deriveProvider(event.userName),
        email: attributes.email ?? null,
        name: attributes.name ?? null,
        picture: attributes.picture ?? null,
        createdAt: now,
        lastLoginAt: now,
    };

    try {
        await docClient.send(
            new PutCommand({
                TableName: TABLE_NAME,
                Item: item,
                ConditionExpression: "attribute_not_exists(userId)",
            })
        );
    } catch (error) {
        if (error?.name !== "ConditionalCheckFailedException") {
            console.error(
                "PostConfirmation DynamoDB PutItem failed:",
                error?.name || "UnknownError"
            );
        }
    }

    return event;
};